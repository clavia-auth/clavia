# Design: Clavia in Go

**Status:** proposed · **Date:** 2026-12-18 · **Issue:** clavia-auth/clavia#543

This document moves the server from PHP 8.5 to Go, in one switch. It changes how Clavia is built and run,
never what it does: every route, document, discovery field, setting, console command, table, Redis value and
security invariant of `CLAUDE.md` is the specification the Go server is held to, and the PHP server, frozen,
is the reference it is measured against until the switch.

## 1. Summary

Clavia 0.22 is about 139,000 lines of PHP in 2,064 files (domain 26k, application 42k, adapters 46k, the
composition root 24k) and 119,000 lines of tests (3,208 test methods), with 81 migrations, three OpenAPI
documents (15,000 lines), 288 catalogue messages and 24 end-to-end scenarios. It runs as PHP-FPM behind
Caddy's FastCGI, share-nothing, with Redis holding even its metrics because no request outlives itself.

The Go server is **one static binary**, `clavia`, whose `serve` command is the HTTP server and whose other
commands are today's console, by the same names. Templates, catalogues, migrations, static files and the
OpenAPI documents are embedded in it. Caddy stays the edge and proxies to it over HTTP.

The move is **big bang**: Clavia is pre-1.0 and has no production deployment to carry across, so there is no
period where PHP and Go serve one instance side by side. The Go code grows beside the PHP code in this
repository, the PHP side takes security and bug fixes only, and one release switches: the Go image replaces
the PHP one, and the PHP code is deleted.

### Goals

- Behaviour unchanged, proven by the gates the PHP server passes: the acceptance suite (run over HTTP
  against Go, §5.6), tenant isolation, the end-to-end scenarios, and the OpenID conformance baseline,
  byte for byte where a document is concerned (discovery, JWKS shapes, error documents).
- The architecture unchanged: the same three rings and two outer namespaces, the same rules, enforced by the
  build (§2, *Enforcement*).
- Standard, modern Go: the standard library first, a few well-maintained libraries used as they are meant to
  be used, `context.Context` everywhere, errors as values, no framework.
- One artifact per platform (linux and darwin, amd64 and arm64), and a FIPS 140-3 build from Go's own module.

### Not in scope

- Any change of behaviour. An improvement found while porting is an issue for after the switch, labelled as
  such; a PHP bug found while porting is fixed in PHP first (the reference must be right), then ported.
- New features. **Actions** (`docs/design/actions.md`, proposed) are built in Go after the switch (§12, question 2).
- The dashboard and the SDKs: they know this server by its discovery and OpenAPI documents only, which do not change.
- Running PHP and Go against one instance: nothing is migrated at runtime.

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| How to switch | **Big bang**: the Go server is built in this repository beside the PHP one and replaces it in one release, once it passes every gate | No production data to carry. A strangler (both servers behind Caddy, by path) would make every Redis value and row a contract between two languages for months, and the hardest surfaces (`/oauth2/authorize` with `/auth/*`) would have to move together anyway |
| Where | **This repository, a Go module at its root**: `go.mod` (`github.com/clavia-auth/clavia`), `cmd/clavia`, `internal/…`, beside `src/` and `test/` | A new repository would lose the issues, the board, the designs, the documents, the end-to-end stack and conformance, which the SDKs and the dashboard point at. A `go/` sub-tree would move at the switch; at the root nothing does. `internal/` keeps every package private to the module |
| A long-lived branch | Rejected: the Go code lands on `main`, slice by slice, through ordinary pull requests | A branch beside 140k lines of moving code would rebase forever and run no required checks |
| The PHP side meanwhile | **Frozen** from the agreement of this design: security fixes and bugs only, each with an issue for its Go port (`port` label). No feature | A port chasing a target that grew 30% in two weeks never arrives |
| Go version | **Go 1.27** (August 2026), the `go` directive pinned, raised deliberately | Its `encoding/json/v2` rejects duplicate member names and invalid UTF-8 by default and matches names exactly, which Clavia's readers require (§7, rule 9); `crypto/pbkdf2` and the FIPS 140-3 module are in the standard library |
| Layout | `internal/domain/<context>`, `internal/application/<context>` and `internal/application/port`, `internal/adapter/primary/{http,cli}`, `internal/adapter/secondary/<kind>`, `internal/configuration`, `internal/bootstrap`; one package per PHP namespace, by the same names in Go's spelling (`Domain\OAuth2` → `internal/domain/oauth2`) | The map from one tree to the other stays obvious while both exist, and after |
| Enforcement | An **architecture test** (`internal/archtest`, over `golang.org/x/tools/go/packages`) holds the rings: the domain imports the standard library's pure packages only (no `time.Now`, `crypto/rand`, `os`, `net`), the application the domain only, adapters never each other, the composition root alone everything. **golangci-lint** with `depguard` (vendor packages per layer), `forbidigo` (`time.Now`, `math/rand`, `os.Getenv` outside their places), `exhaustive` (every result type switched on), `gosec`, `errcheck`, `staticcheck`, `revive`; `gofumpt`; **govulncheck** | The rules of `CLAUDE.md` *Architecture* are build failures today (deptrac, `DependencyRuleTest`, Psalm level 1); a review comment would be a regression. deptrac has no Go counterpart: a test of our own states the rings in code, and the linters hold the rest |
| Dependency injection | **Plain constructors** in `internal/bootstrap`, one function per service as today's factories, no container | Go needs no container to keep "the composition root is the only place that knows everything". Rejected: `google/wire` (code generation for what is plain code), `uber/fx` (service location at runtime) |
| Results and errors | A use case returns `(Result, error)`. Expected outcomes are a **sealed interface** (an unexported marker method) switched on exhaustively (`CodeIssued`, `RequestRefused`, `LoginRequired`…); protocol errors (`OAuth2Error`, `BearerTokenError`) and domain refusals (`InvalidValue`, `AlreadyExists`, `NotFound`) are typed errors read with `errors.As` | PHP's unions and exceptions, in Go's idiom. `exhaustive` gives back what Psalm's union checks gave |
| Value objects | Unexported fields, a `New…`/`Parse…` constructor returning an error, methods on values, never pointers to mutable state; "clone with" is a method returning a copy | Always valid, immutable, as rule 8 asks |
| The tenant and the transaction | **Carried by `context.Context`**: `TenantScope.Within(ctx, tenant, fn)` and `TransactionManager.Transactional(ctx, fn)` return contexts their callees receive; every port method takes `ctx` first. Outside a scope, `tenancy.Current(ctx)` fails (`NoTenantInScope`) | PHP's scope is ambient state, safe in a process that serves one request. Go serves thousands at once in one process: ambient state would leak a tenant into another request's goroutine. A context cannot |
| HTTP | **`net/http`** and its `ServeMux`, a middleware chain of our own in the order of `CLAUDE.md` (*The pipeline*), a router wrapper that answers exactly the methods a route lists | No framework is needed for 153 routes. The wrapper exists because `ServeMux` lets a `GET` pattern answer `HEAD` and redirects unclean paths (§7, rule 1). Rejected: chi, echo, gin |
| PostgreSQL | **pgx v5** with its pool, behind the one door (`Database`): SQL written out, named arguments, plain rows; owner and application roles as today | The door's rules carry over unchanged. Rejected: an ORM; `sqlc` (the door adds the tenant and the role checks to every statement, which generated code would bypass) |
| The tenant on a pooled connection | **Every statement runs in a transaction**, and the transaction's first statement is `set_config('clavia.tenant_id', $1, true)`: local to the transaction, gone at its end | PHP sets it for the session (`false`), safe because FPM's connection dies with the request. A pooled connection outlives it: a session setting would hand the next borrower the last tenant. A local one cannot survive the transaction |
| Migrations | **The 81 files unchanged**, applied by a runner compatible with `schema_migrations` (same names, same checksums, one transaction each) | The schema is the specification and already tenant-ready. Squashing is a question for 1.0 (§12, question 1) |
| Redis | **`redis/go-redis` v9**, the same keys (`Keys`) and the same JSON values, `GETDEL` for handles | Keeping the shapes lets the parity harness (§5.6) prepare state from PHP and read it from Go |
| Signing and verifying JOSE | **No JOSE library.** The compact JWS is assembled and verified on the standard library (ES256, Ed25519 and `EdDSA`, RS256; never PS256, never `none`, a MAC refused); JWE request objects are opened on it too (`RSA-OAEP-256` through the `EncryptionKeys` port, `A256GCM`, `A128GCM`, `A256CBC-HS512`, `A128CBC-HS256` per RFC 7518 §5.2); JWKs parsed by our own reader | Today a library verifies and the code signs; each algorithm list is Clavia's, narrower than any library's, and the key unwrap must go through the port (a KMS holds the key). Hand-written cryptography is held to the JOSE cookbook's vectors (RFC 7520) and to the PHP suite's refusals. Rejected: `go-jose` (cannot unwrap through a port, names algorithms its own way), `jwx` (a large surface for five algorithms) |
| Passwords and secrets | `crypto/pbkdf2` (PBKDF2-HMAC-SHA-256, 600,000, the PHC string), `crypto/aes` GCM for `SecretCipher` with the same `base64(nonce ‖ ciphertext ‖ tag)`, `crypto/subtle` for every comparison | The known-answer tests of the PHP suite pass unchanged. Go's FIPS 140-3 module (`GOFIPS140`) replaces "OpenSSL's FIPS provider when the system runs in FIPS mode" |
| Passkeys | **`go-webauthn/webauthn`'s `protocol` package** behind `PasskeyVerifier`, the counter still decided by the domain | The only maintained Go implementation; used at the protocol level, as `web-auth/webauthn-lib` is used today. `PasskeyVerifierContract`'s genuine responses are the gate |
| SAML | **`russellhaering/goxmldsig`** (signatures) over **`beevik/etree`**, and our own response rules and XML Encryption (RSA-OAEP through the port, AES-GCM, AES-CBC only without `require_gcm`) | The riskiest slice (§9, slice 12). goxmldsig verifies the signed element and returns it, which is the defence against signature wrapping. Rejected: `crewjam/saml` (its own state and cookies, looser algorithm choices), `gosaml2` (no unwrap through a port) |
| Templates | **`html/template`**, contextual escaping, the same layout and partials | Escaping becomes the default instead of a discipline; `AuthPagesEscapingTest` stays, rendering every page with hostile values |
| Words | **`nicksnyder/go-i18n` v2**, the catalogues converted once from ARB to TOML (288 messages: 8 plurals by CLDR rules, no `select`, numbers and dates formatted before), `golang.org/x/text/language` for `Accept-Language` and `ui_locales` | The maintainer's choice. ICU MessageFormat has no maintained Go implementation, and the catalogue uses only what go-i18n has |
| Custom CSS | The policy (`CustomCssPolicy`) ported as domain code; the parser **`tdewolff/parse` v2's CSS parser**; the round trip (`readsTheSame()`) kept | No Go library sanitises CSS; a strict tokenizer and parser under Clavia's allowlist is what `sabberworm/php-css-parser` is used as today |
| The OpenAPI validator | **Ported**, Clavia's own, with its strictness: refusals at load, exact coercion, every violation listed, no value repeated | It is part of the contract's meaning (`"02"` is not an integer; a parameter twice is refused). Rejected: `kin-openapi` and `libopenapi-validator`, looser on exactly those points |
| Console | **`spf13/cobra`**, the commands by today's names (`db:migrate`, `keys:rotate`…), `--tenant`, exit codes 64 and 78 | Kits, guides and `ManagementGuidesTest` name them; nothing changes for an operator |
| Settings | A `Settings` struct whose fields carry their variable and range in tags (`env:"CLAVIA_ROOT_DOMAIN"`, `range:"1,86400"`), read by a loader of our own in `internal/configuration` (no vendor), the same cross-checks and warnings | The same one-place recipe: a setting is a field, a default, a doc comment, a range, a test |
| Work after the response | `DeferredTasks` keeps its contract: a bounded in-process queue, served by a few goroutines, each task in its tenant, **drained on shutdown** within `CLAVIA_SHUTDOWN_TIMEOUT` | Go has no `fastcgi_finish_request()`; it does not need one. Rejected: a bare `go` statement per task, lost at shutdown and unbounded under load |
| Workers | Unchanged in kind: `jobs:run`, `webhooks:deliver`, `fga:sync` and the daily ones stay commands run every minute or day, each tenant in turn | The kits schedule them today; claims (`FOR UPDATE SKIP LOCKED`) already make parallel runs safe. Running them inside `serve` is a later choice |
| Metrics | **`prometheus/client_golang`**, in-process, the same names and labels; `RedisMetrics` goes | Redis held them only because no PHP request lives long enough to keep a counter. Each replica is scraped on its internal listener |
| Logs | **`log/slog`**, JSON to stderr, the 12-character error reference kept | The standard library's structured logger; monolog's role, nothing more |
| Outbound HTTP | `net/http` with a `net.Dialer` whose `Control` hook connects only to the addresses `OutboundUrlPolicy` checked; no redirect, the same timeouts and size bounds | `PinCheckedAddresses`, in one place the standard library provides for it |
| Mail | **`wneessen/go-mail`** for SMTP (STARTTLS required unless turned off, SMTPS on 465), behind `MailTransport` | `net/smtp` is frozen and lacks what `RenderedMailer` needs |
| KMS | `aws-sdk-go-v2` (KMS, SQS), `cloud.google.com/go/kms`, Azure Key Vault by REST as today, **all compiled in** | They are Composer suggestions today because PHP installs are per site; a binary is built once. Build tags would split the tested matrix (§12, question 5) |
| OpenFGA | Our own small client, as today (`OpenFgaDecisionEngine`, the same failures, timeouts, batch sizes) | Its fail-closed mapping is Clavia's, tested by `DecisionEngineContract` against a real OpenFGA. Rejected: the OpenFGA Go SDK (retries and its own error model) |
| The QR code | `rsc.io/qr` for the matrix, the SVG drawn by the adapter as `QrCodeSvg` does | A matrix is all the adapter needs |
| The edge | Caddy stays: TLS, on-demand certificates, the host rules, `/dashboard`; it proxies to `serve` (`reverse_proxy`), and the internal listener (`/healthz`, `/metrics`, `/tls/ask`) is a second `http.Server` on its own port. Static files are served by `serve` from the binary | A second listener replaces the FastCGI parameter `CLAVIA_LISTENER=internal`: a port nobody outside reaches is a clearer boundary than a parameter. Caddy no longer needs the static files' volume |
| The client's address | Caddy sends it in `Clavia-Client-Ip`, replacing whatever came in; `serve` believes that header only from a peer `CLAVIA_TRUSTED_PROXIES` names, otherwise the peer's own address | Today Caddy passes `{client_ip}` as `REMOTE_ADDR`, which a client cannot forge over FastCGI; over HTTP a header can be forged, so it is trusted from Caddy alone |
| Tests | `testing`, `go-cmp`; the three suites kept (unit, integration with `//go:build integration`, acceptance in process with `httptest`); contracts as shared test functions run against the double and the adapter | Rule 9 and *Testing* of `CLAUDE.md`, in Go's idiom |
| The parity harness | **The PHP acceptance suite, run over HTTP against the Go server** until the switch (§5.6) | 116 files and 38,000 lines that already state the behaviour. Porting them first and trusting the port would test the port with itself |
| End to end | The Gherkin features unchanged, run by **`cucumber/godog`**, the step definitions ported at the switch | The features are language-neutral; only Behat's contexts are PHP |
| Release | **GoReleaser**: archives per platform, checksums, SBOMs, cosign signatures; the image `ghcr.io/clavia-auth/clavia` on `gcr.io/distroless/static` (`nonroot`), amd64 and arm64, and a `-fips` variant | The same image name and tags, so the dashboard's workflow and the kits only change their configuration |
| Versioning | The first Go release is the next minor (`0.23.0`), its changelog's *Upgrading* naming the runtime change | Pre-1.0; nothing an operator calls changes |

## 3. Settings

Every `CLAVIA_*` setting keeps its name, default, range and meaning. New, for a process that lives:

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_HTTP_ADDRESS` | `:8080` | Where `serve` listens for Caddy |
| `CLAVIA_INTERNAL_ADDRESS` | `:8081` | The internal listener: `/healthz`, `/metrics`, `/tls/ask`. Refused when equal to the public one |
| `CLAVIA_SHUTDOWN_TIMEOUT` | `25` (seconds, 1–300) | How long a stopping server finishes its requests and drains its deferred tasks |
| `CLAVIA_DATABASE_MAX_CONNECTIONS` | `20` (1–500) | The application role's pool, per process |
| `CLAVIA_DEFERRED_TASK_WORKERS` | `4` (1–64) | Goroutines serving the deferred tasks |
| `CLAVIA_DEFERRED_TASK_QUEUE` | `1000` (10–100,000) | Tasks waiting at most; past it a task is run in its request, logged |

`CLAVIA_TRUSTED_PROXIES` now also says whose `Clavia-Client-Ip` is believed (§2). The kits name Caddy's
network. Nothing is removed: `CLAVIA_LISTENER` was never a setting, only a FastCGI parameter Caddy set.

## 4. Model

### 4.1 The map

| PHP | Go |
|---|---|
| `src/Domain/OAuth2/AuthorizationCode.php` | `internal/domain/oauth2/authorization_code.go` |
| `readonly final class` with a private constructor | a struct with unexported fields and a `New…` returning `(T, error)` |
| `clone with` | a method returning a modified copy |
| enum | a named string or int type, its values constants, a `Parse…`, `exhaustive` over switches |
| union result (`A \| B \| C`) | a sealed interface `interface{ isAuthorizeResult() }`, switched exhaustively |
| exception `InvalidValue`, `NotFound`… | an error type, `errors.As` |
| `#[\NoDiscard]` | a returned value or error the linter checks (`errcheck`, `unusedresult`) |
| a port (interface) | an interface in the domain (repositories) or `application/port`, `ctx` first |
| `TransactionManager::transactional(callable)` | `Transactional(ctx, func(ctx context.Context) error) error` |
| `TenantScope::within()` | `Within(ctx, tenant, func(ctx context.Context) error) error` |
| `Clock`, `RandomSource` | the same ports, `SystemClock` and `SystemRandomSource` the only callers of `time.Now` and `crypto/rand` |
| a factory in `Bootstrap\Container` | a function in `internal/bootstrap` |
| `ConfigProvider::CONSOLE_COMMANDS`, `EVENT_SUBSCRIBERS` | two lists in `internal/bootstrap`, tested complete as today |
| `test/Support/Fake` | `internal/…/fake` packages beside the port (`porttest` for contracts) |

For example, the port everything that issues a token goes through:

```go
// TokenSigner signs; it never hands out a key (docs/design/go-migration.md §4.1).
type TokenSigner interface {
	ActiveKey(ctx context.Context) (SigningKeyReference, error)
	Sign(ctx context.Context, key SigningKeyReference, signingInput []byte) ([]byte, error)
	PublicKeys(ctx context.Context) ([]oidc.PublicJWK, error)
}
```

### 4.2 What has no counterpart

- **The error-to-exception conversion** of PHP warnings: Go has no notices. Its counterpart is `recover` in
  the outermost middleware, logging a panic under a reference and answering a bare `500`.
- **`AfterResponseTasks` and `fastcgi_finish_request()`**: the response is written, then the task is queued (§2).
- **`RedisMetrics`**: replaced by in-process collectors.
- **`php-db`'s pin and its `LASTVAL()` workaround**: gone with the library.
- **`EntryPointTest`'s `default_mimetype`**: Go sets `Content-Type` only by sniffing a body it writes; the
  test is ported as is.

### 4.3 Shared fixtures between the two languages

Until the switch, `test/fixtures/known-answers/` holds the vectors both suites read: `SecretCipher`, PBKDF2,
digests, `Base64Url`, token formats, Redis values, the conversions of `Timestamp`. A difference is caught by
whichever suite runs.

## 5. Flows

The protocol flows are `CLAUDE.md`'s, unchanged. What changes is how a request and a command run.

### 5.1 A request

1. `serve` accepts the connection (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, and a
   header size bound: a Go server has no FPM in front to bound it).
2. The client's address is settled (§2).
3. The chain: error handler (recover, reference) → tenant (host → `TenantIdentity`, `404` before routing) →
   audit context → routing (the method listed, or `405`; no implicit `HEAD`; no path cleaning) → metrics →
   per-surface authentication → handler.
4. The handler reads parameters with the parameter reader (repeated names refused, the body never merged
   with the query), calls one use case with the request's context, maps the result.
5. A use case's transaction borrows one pooled connection, sets the tenant locally, commits or rolls back;
   the tenant cannot outlive it.
6. Tasks deferred during the request are queued after the response is written, each with its tenant.

### 5.2 A console command or a worker

`clavia <command> [--tenant=<slug>]`: the settings are loaded and checked (exit 78), the tenant resolved
(exit 64), the command runs in its scope. A worker without `--tenant` takes every tenant in turn
(`TenantRotation`), as today.

### 5.3 Starting and stopping

`serve` builds the services (no connection opened: connections stay lazy, `/healthz` touches nothing), listens
on both addresses, and on `SIGTERM` stops accepting, finishes requests in flight, drains the deferred tasks,
closes the pools, all within `CLAVIA_SHUTDOWN_TIMEOUT`. Kubernetes' `terminationGracePeriodSeconds` in the
chart exceeds it.

### 5.4 A worker beside a server

Unchanged: the kits run the scheduled commands from the same image, one process per run.

### 5.5 Migrating the database

`clavia db:migrate` as the owner, then the grants to the application role, as today; the same files, the same
checksums, so a database migrated by PHP is up to date for Go and the reverse.

### 5.6 The parity harness

`AcceptanceTestCase` gains a second transport. With `CLAVIA_ACCEPTANCE_URL` set, `request()` sends its
PSR-7 request over HTTP to that server (the Go one, in the test stack) instead of handling it in process,
with the same hosts and cookies. What the tests prepare through the container (users, clients, APIs, keys,
the mail outbox) is written by the PHP repositories to the same PostgreSQL and Redis the Go server reads,
which is why schema and values stay identical (§2).

- **Time**: a test that freezes the clock writes the instant to a Redis key that a Go build with the
  `testclock` tag reads as its `Clock`. That build is never released (`DeploymentKitTest` checks the image's
  build tags).
- **What cannot cross**: assertions on the PHP logger (17 files), and tests that call a use case directly.
  They are marked `#[Group('in-process')]` and skipped in the HTTP run; their Go counterparts are Go tests.
- **A report, then a gate**: the HTTP run lists, by test, what passes against Go. A slice's *Done when*
  names the tests of its surface; the switch needs them all but the in-process group.

Slice 11 measures the share the harness can run before anything depends on it. Below two thirds of the
tests, it is kept for the surfaces it covers and the rest are ported as Go acceptance tests first.

## 6. Interfaces

### 6.1 Unchanged

- Every route, method, status, header, cookie and page of the six surfaces.
- `docs/openapi/*.yaml`, discovery, the JWKS, the guides and the published reference.
- Every `CLAVIA_*` setting (§3 adds some), every console command, its options and exit codes.
- The schema, its migrations, and the Redis keys and values.
- The image's name and tags; the scheduled commands the kits run.

### 6.2 Changed

- **The image**: distroless, one binary, no FPM; the entry point `clavia serve`.
- **The Caddyfiles** (development, and production, which the end-to-end stack runs): `reverse_proxy`
  to `serve` instead of `php_fastcgi`, `header_up Clavia-Client-Ip {client_ip}`, the internal listener
  on its own upstream, no static file server. `DeploymentKitTest`, ported to Go, keeps them in step.
- **The kits**: Compose and Helm start `clavia serve`, probe `/healthz` on the internal port, give
  `CLAVIA_TRUSTED_PROXIES` Caddy's network, and set the shutdown grace.
- **The development stack**: a `go` service in `docker-compose.yml` (the toolchain, `go run` and `go test`),
  beside `php` until the switch.
- **CI**: a new workflow, `go.yml` (lint, architecture, unit, integration, acceptance, the parity run);
  `ci.yml` is the maintainer's (§10).

### 6.3 The dashboard and the SDKs

Nothing. The dashboard's end-to-end job runs `ghcr.io/clavia-auth/clavia:edge`, which becomes the Go image
at the switch; the SDKs test against the same stack.

## 7. Security rules

Every invariant of `CLAUDE.md` holds. These are the ways Go would break one without a rule:

1. **No implicit `HEAD`, no path redirect.** `ServeMux` lets `GET` patterns answer `HEAD`, and redirects
   `//x` and `/a/../b`; the router wrapper answers only listed methods and never redirects
   (`HEAD /oauth2/authorize` would mint a code). Tested for every route.
2. **The host only selects.** `Request.Host` is compared with the derived hosts and never used to build a
   URL, as today; `Request.URL` is never trusted for scheme or host.
3. **No merged parameters.** `Request.Form` and `FormValue` merge the query into the body and keep the first
   of repeated values; they are banned (`forbidigo`), and the parameter reader refuses a name twice.
4. **No tenant on a pooled connection** (§2): the setting is local to its transaction; a statement outside a
   transaction is not possible through the door; the pool's `AfterRelease` resets the session anyway.
5. **No tenant across goroutines.** A goroutine started by the code takes the context of its caller, or a
   context built from a recorded tenant; `context.Background()` is banned outside `main`, the workers' loop
   and tests (`forbidigo`).
6. **No time or randomness in the domain**: `time.Now`, `crypto/rand` and `math/rand` are banned outside
   their adapters; `math/rand` everywhere.
7. **Constant time.** Secrets, digests, handles, `state` and CSRF tokens are compared with `crypto/subtle`;
   `==` on them is a review failure and, where a type wraps them, impossible (no `==` on the type's API).
8. **Bounded input.** `http.MaxBytesReader` on every body, a header bound, timeouts on the server and every
   client; a goroutine per request is bounded by the server, the deferred queue by its setting.
9. **Strict JSON.** `encoding/json/v2`: duplicate names and invalid UTF-8 refused, names matched exactly,
   unknown members as the contract says. A request object, an assertion, a DPoP proof or a body naming a
   member twice is refused, as today.
10. **Strict URIs.** URIs that must compare exactly are compared as the strings received; `net/url` parses
    only to read, never to rebuild a URI handed back (a redirect URI is appended to, never re-encoded).
11. **Escaping by context.** Only `html/template`; `template.HTML` and its siblings are banned outside the
    QR code's SVG and the catalogue's emphasis, each with a test of hostile input.
12. **Panics answer nothing.** A panic is a logged reference and a bare `500`; it never writes a partial
    response, and a panic in a deferred task is logged and the task dropped.
13. **No secret in logs.** `slog` values of the secret types (`Secret`, `Digest` of a handle, keys) render as
    `[redacted]` (`LogValuer`), as the PHP code never logs them.

## 8. Tests

- **Go suites**, each slice's own: unit (domain rules, use cases over the doubles, pure adapters), integration
  (an adapter against PostgreSQL, Redis, OpenFGA), acceptance (the composed server in process, `httptest`).
- **Contracts**: every port's contract run by its double and its adapter, `TenantIsolationContract` included.
- **Known answers** shared with PHP (§4.3).
- **Architecture**: `internal/archtest`, the lint configuration, and a test that every command and subscriber
  is listed.
- **The parity harness** (§5.6): the PHP acceptance suite over HTTP, a report per slice, a gate at the switch.
- **Documents**: the ports of `OpenApiDocumentationTest`, `OpenApiExamplesTest`, `ManagementApiTest`,
  `AuthorizationServerCoverageTest`, `AuthorizationApiCoverageTest`, `DiscoveryAgreesWithDocumentTest`,
  `ManagementGuidesTest`, `CatalogueTest`, `StylesheetContractTest`, `LicenseHeaderTest`.
- **End to end** on the Go image, by godog, the same 24 scenarios and tenant isolation.
- **Conformance**: the nightly plans against the Go stack, outcomes equal to `conformance/baseline.json`.
- **Fuzzing** (`go test -fuzz`) of the readers a stranger feeds: the parameter reader, JWS and JWE parsing,
  the SAML response reader, the CSS parser, the SCIM filter and patch paths, the OpenAPI validator.

## 9. Slices

Each is one pull request (the large ones are cut further when they become issues), and lands on `main` with
green checks. *Done when* always includes: `go.yml` green, the lint and architecture tests clean, every new
port with its double and contract.

**Ground**

1. **The module.** `go.mod`, `cmd/clavia`, the `internal` tree, the lint configuration, `internal/archtest`,
   the licence header test, `go.yml`, the `go` service in the development stack, `internal/CLAUDE.md` (the Go
   conventions until the switch). *Done when* an empty `clavia` builds for the four platforms and the
   architecture test fails on a planted violation.
2. **Settings.** `Settings`, the loader, ranges, cross-checks, warnings, `clavia config`, exit 78. *Done when*
   `clavia config` prints what `bin/clavia config` prints for the test environments (a golden test).
3. **The shared kernel.** `domain/shared` and its errors; `Clock`, `RandomSource`; the known-answer fixtures (§4.3).
4. **Secrets.** `SecretCipher`, the PBKDF2 hasher, digests. *Done when* the shared vectors pass in both languages.
5. **The database door and migrations.** pgx, the two roles, the refusal of a bypassing role, the local
   tenant, transactions, `AlreadyExists` on 23505, `Timestamp`, the runner, `db:migrate`, `db:status`.
   *Done when* Go migrates an empty database to the same schema as PHP (a `pg_dump --schema-only` compare) and
   accepts a database PHP migrated.
6. **Tenancy at the core.** `domain/tenancy`, `TenantScope` on contexts, `ResolveTenant`, `TenantHosts`,
   `CurrentHosts`, the isolation contract's scaffold.
7. **Redis.** The client, `Keys`, the value shapes. *Done when* each store's value round-trips with PHP's
   (shared fixtures).
8. **The HTTP and console skeletons.** Both listeners, the chain of §5.1, the router wrapper, the parameter
   reader, cookies, the security headers, `/healthz`, shutdown; cobra, `--tenant`, exit codes. *Done when*
   rules 1 to 3 and 8 of §7 have their tests.
9. **Pages and words.** `html/template` layout and partials, `PageRenderer`, the catalogues converted
   (a script, kept until the switch), `LanguageChoice`, static files with digests, branding stylesheet links.
   *Done when* `CatalogueTest` and the escaping harness run (no page yet).
10. **The OpenAPI validator.** Ported with its tests; the three documents load.
11. **The parity harness.** The HTTP transport, the `testclock` build, the `in-process` group, the report in
    `go.yml`. *Done when* the report runs against the slice 8 server and the share of §5.6 is measured.

**Risk first**

12. **SAML's core.** Response reading, signature (goxmldsig), XML Encryption through the port, every refusal
    of `SamlServiceProviderContract` and `TestIdentityProvider`'s attacks. *Done when* that contract passes.
13. **JOSE.** JWS assembly and verification, JWE opening, JWKs, the RFC 7520 vectors, the refusals of the PHP
    suites (`typ`, algorithms, `kid`, members twice). *Done when* the vectors and refusals pass and fuzzing runs.
14. **Custom CSS.** `CustomCssPolicy`, the parser adapter, the round trip, every hostile case.

**The server, by context** (in dependency order; each brings its handlers, pages, Management API operations
and console commands, and turns its part of the parity report green)

15. Domain events, the audit trail and its four trails, `AuditTrailsTest`.
16. Identity, connections and the user directory (Management API users, connections).
17. Clients, APIs, roles, client and user grants.
18. Signing, encryption and SAML keys, the KMS backends, key custody per tenant, the JWKS.
19. The authorization endpoint and the token endpoint: codes, PKCE, consent, the three grants, client
    authentication (secrets and `private_key_jwt`), the failure throttles.
20. PAR, request objects (signed, encrypted), DPoP.
21. Device authorization, introspection, revocation, dynamic registration (both policies, RFC 7592, the purge).
22. OpenID Connect: ID tokens, userinfo, discovery, custom claims, both logouts.
23. Sign-in: the login page, passwords, sessions, passwordless, self-service accounts, the password screen, mail.
24. Second factors: TOTP, recovery codes, step-up, enrolment on the way, MFA policies.
25. Passkeys and their policies.
26. External sign-in: social and OpenID Connect providers, the outbound URL policy.
27. SAML connections and sign-in, on slice 12's core.
28. The rest of the Management API (audit, keys, webhooks' management, provisioning tokens, initial access
    tokens, branding, password screening).
29. Bulk jobs and the SQS import.
30. Webhook delivery.
31. SCIM.
32. Fine-grained authorization: the engine, the identity feed, the Authorization API, AuthZEN, operators' reads.
33. Tenants' lifecycle, organisations, branding, custom domains, tenant keys at the provider.
34. Workers across tenants and the development commands (`seed-dev`, `authorize-url`, `mail:outbox`,
    `dashboard:register`).
35. Metrics.

**The switch**

36. **Images and kits.** The distroless image (and `-fips`), both Caddyfiles, Compose (development, end to
    end, production), the chart, `DeploymentKitTest` in Go. *Done when* the end-to-end stack runs the Go image.
37. **End to end on Go.** godog over the unchanged features, `e2e.yml` on the Go image. *Done when* the 24
    scenarios pass.
38. **Conformance on Go.** *Done when* a run's outcomes equal the baseline.
39. **Release tooling.** GoReleaser, signatures, SBOMs, `release.yml`, `publish-image.yml`, `image.yml`.
40. **The switch.** The parity report complete; the PHP code, its tests, Composer, Psalm, deptrac, PHPCS and
    `docker/php` deleted; `CLAUDE.md` rewritten (§11); the skills and `CONTRIBUTING.md` say `make check`;
    the changelog of `0.23.0`. *Done when* `main` builds and tests with no PHP, and the maintainer gives the go
    to tag.

## 10. What the maintainer's files need

None is changed by a slice; each is named in the pull request that needs it.

- `.github/workflows/ci.yml`: nothing until the switch, which replaces it by `go.yml` or folds one into the
  other; meanwhile **the ruleset's required checks** should gain `go.yml`'s jobs from slice 1.
- `Makefile`: `go-check`, `go-test`, `go-lint` from slice 1; at the switch, `check`, `test`, `lint` run Go.
- `.env.example`: the settings of §3 (slice 8); `CLAVIA_TRUSTED_PROXIES` for the development Caddy (slice 36).
- `setup-ssl.sh`: nothing.

## 11. Changes to CLAUDE.md

Until the switch, `internal/CLAUDE.md` holds the Go conventions (layout, errors, contexts, the rules of §7), so
work in `internal/` reads both. At the switch, `CLAUDE.md` is rewritten for Go: *Commands* (`make check` and
`go`), *Repository map*, *Architecture* (packages, the architecture test, golangci-lint), *Composition root
and request lifecycle* (§5), *Conventions* (Go's), *Testing*, *Recipes*, *Known issues and decisions* (the
libraries of §2). The flows and the security invariants keep their text, which is about behaviour, not PHP.

## 12. Open questions

1. **Squash the migrations?** With no production database, the 81 files could become one baseline.
   *Recommendation:* no, not now: the parity harness needs PHP and Go on one schema, and 1.0 is the natural
   point to decide it.
2. **Actions.** Proposed for PHP on 2026-12-17; its runner is already a separate process behind a port, so
   it is language-neutral. *Recommendation:* agree its design now and build it in Go, after the switch (or
   after slice 23, if it cannot wait), never in PHP.
3. **The last PHP release.** *Recommendation:* `0.22.x`; the freeze starts when this design is merged.
4. **The parity harness's threshold.** *Recommendation:* two thirds (§5.6); below it, port the acceptance tests
   of each surface to Go first and keep the harness for what it covers.
5. **KMS SDKs compiled in or behind build tags?** *Recommendation:* compiled in. Measure the binary in slice
   18; tags only if it passes 80 MB.
6. **Workers inside `serve`.** A process that lives could run the minute workers itself and spare the
   scheduler. *Recommendation:* not in the port (behaviour and kits unchanged); a design after the switch.
