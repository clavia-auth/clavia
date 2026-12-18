# CLAUDE.md

Guidance for working in this repository: what Clavia is, how it is built, how its flows work,
and the rules a change must keep.

Clavia is an open-source OAuth 2.1 / OpenID Connect authorization server, a self-hosted
alternative to Auth0. It provides the OAuth 2.1 flows, interactive sign-in with second factors,
social and enterprise connections, and a Management API. It is written in PHP 8.5 on Mezzio,
with PostgreSQL and Redis, in a strict hexagonal architecture that the build enforces.

**The bar:** the code and the architecture are to be perfectly written and documented.
Conformance to the specifications and documentation of every public API are part of "done".
Write standard, modern PHP: strict types, PSR interfaces, well-maintained libraries used as they
are meant to be used, the platform's own defaults. Choose by what is correct, secure and
maintainable. Only the RFCs and the security invariants below are fixed; everything else is
open to a better design.

## Contents

1. [Working agreements](#working-agreements)
2. [Commands](#commands)
3. [Repository map](#repository-map)
4. [Architecture](#architecture)
5. [Hosts, surfaces and storage](#hosts-surfaces-and-storage)
6. [The domain](#the-domain)
7. [Flows](#flows)
8. [Security invariants](#security-invariants)
9. [Conventions](#conventions)
10. [Testing](#testing)
11. [Recipes](#recipes)
12. [Definition of done](#definition-of-done)
13. [Known issues and decisions](#known-issues-and-decisions)

---

## Working agreements

- **Frozen at 0.22** (#545). Clavia is rebuilt from scratch in Go in
  [clavia-server](https://github.com/clavia-auth/clavia-server) (#543), which keeps this server's whole public
  contract and uses it as the reference. This repository takes security fixes and bug fixes only, released as
  `0.22.x`; a feature, however small, is an issue in clavia-server. A fix here says so in its pull request, so it
  is ported there.
- **Work goes through the backlog and pull requests.** Claude takes an issue, works on a branch,
  commits, pushes and opens a pull request, then merges it itself, squashed, once every required
  check is green, unless the maintainer said to wait for their review. Claude never approves,
  pushes to `main` (a ruleset protects it) or bypasses a ruleset (`--admin`); a design's pull
  request is the maintainer's to merge, and a release tag waits for their go. The steps are
  skills in `.claude/skills/`: `ticket-pick`, `ticket-work`, `ticket-review`, `ticket-triage`,
  `ticket-design`, `ticket-release`; `CONTRIBUTING.md` describes the board they move issues on.
- **Files the maintainer owns**, changed only on request: `.env.example`, `setup-ssl.sh`,
  the `Makefile` and `.github/workflows/ci.yml`. (`release.yml` is new and ordinary.) Report what they need instead.
- **`php-db/*` is pinned. Never `composer update` it** (see
  [Known issues](#known-issues-and-decisions)).
- **Every PHP file starts with the BSD-3 header in `.docheader`.** `LicenseHeaderTest`
  enforces it.
- **`composer check` is green before anything is proposed.**

## Commands

Everything runs in the `php` container, so the host needs only Docker and mkcert.

| Command | What it does |
|---|---|
| `make up` / `make down` | Start or stop Caddy, PHP-FPM, PostgreSQL (development and test), Redis, OpenFGA with its own PostgreSQL, and Mailpit (development mail, read at `http://127.0.0.1:8025`: `.env.example` sends SMTP to `mailpit:1025`); the ports are published on `127.0.0.1` only (`CLAVIA_BIND_ADDRESS` changes it), and Caddy answers to `auth.*` and `management.*` on the `clavia-edge` network, which another development stack joins as an external network; PHP-FPM trusts the mkcert CA of `certs/rootCA.pem` and may call private addresses (`CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES`, development only), so it reaches such a stack's back-channel logout URI or webhook |
| `make key` | Write a fresh `CLAVIA_SECRET_ENCRYPTION_KEY` to `.env` unless one is set (`clavia secrets:generate-key`); after `make install` |
| `make install` | `composer install` |
| `make migrate` / `make db-status` | Apply pending migrations / list them |
| `make reset` | Delete the development storage (PostgreSQL, Redis, OpenFGA's database), start again, migrate and seed; asks first unless `FORCE=1` |
| `make seed` | Development data: user, clients, the Management API (and the Authorization API where `CLAVIA_FGA_URL` names an engine), a signing key, the dashboard client (`clavia seed-dev`); the machine client and the dashboard client have fixed ids, so a `make reset` does not invalidate a `.env` holding them |
| `make authorize-url` | An authorization URL with a fresh PKCE pair, and the `curl` that redeems the code |
| `make config` | Every `CLAVIA_*` setting as the server sees it |
| `make check` | `composer check`: PHPCS, Psalm, deptrac, PHPUnit |
| `make test` / `lint` / `analyse` / `arch` | One part of `check` |
| `make shell` | A shell in the PHP container |

`composer check` runs `cs-check` (PHPCS, PSR-12, 120 columns), `static-analysis` (Psalm level 1,
no baseline), `arch` (deptrac, failing on uncovered classes) and `test` (PHPUnit 13). CI runs
the same command against PostgreSQL 17 and Redis 7.

The console is `bin/clavia`:

| Command | Purpose |
|---|---|
| `config` | Print the settings |
| `db:migrate`, `db:status` | Schema migrations, as the tables' owner (`CLAVIA_DATABASE_MIGRATION_URL`); `db:migrate` then grants the application's role |
| `secrets:generate-key` | A value for `CLAVIA_SECRET_ENCRYPTION_KEY` |
| `keys:generate`, `keys:rotate`, `keys:list` | Signing keys (the `postgres` backend only) |
| `encryption-keys:generate [--next]`, `encryption-keys:rotate`, `encryption-keys:list` | The keys clients encrypt request objects to (`postgres`), apart from the signing keys |
| `saml-keys:generate`, `saml-keys:rotate`, `saml-keys:list` | The SAML service provider's signing and encryption keys (`postgres`): rotation is next → current → retired |
| `management-api:register`, `management-api:scopes` | Register the Management API; list its scopes |
| `clients:create-m2m [--third-party]`, `clients:grant [--for-people]` | Machine clients and their grants on an API; with `--for-people`, an application's user grant |
| `apis:user-access <identifier> all\|granted` | Which applications may act for people on an API, system ones included |
| `clients:registration-token` | An initial access token for client registration, printed once |
| `dashboard:register [--include-system]` | The dashboard's client, `clavia-dashboard`, in every tenant (or the one `--tenant` names), by its key; the system tenant's only with `--include-system` |
| `tenants:create <slug> <name> [--administrator=<email>]`, `tenants:list`, `tenants:delete <slug> --confirm` | Tenants, from the system tenant alone (exit 64 with `--tenant`); the bootstrap client's secret printed once |
| `jobs:run` | Run the queued bulk jobs on the users (imports, exports), then exit; run every minute; like every worker, every tenant in turn without `--tenant` |
| `webhooks:deliver` | Send the webhook deliveries due, then exit; run every minute |
| `fga:sync`, `fga:resync <api>` | Send the identity changes OpenFGA has not taken (run every minute); bring an API's store back into step with Clavia's roles |
| `users:import-sqs <queue-url>` | Import accounts from an AWS SQS queue, one per message, until stopped |
| `clients:purge-unused` | Delete self-registered clients never issued a token after `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME` days; run daily |
| `roles:create`, `roles:assign`, `roles:list` | Roles, including the first administrator |
| `audit:purge` | Delete audit events older than `CLAVIA_AUDIT_RETENTION_DAYS`; run daily |
| `domains:check` | Look for every verified custom domain's `TXT` record, and switch off those missing it seven days; run daily |
| `mail:outbox` | The last messages of the `console` mail backend (development) |
| `seed-dev`, `authorize-url` | Development only |

`bin/clavia` refuses every command on an invalid configuration (exit 78), and prints
`Settings::warnings()` to stderr. Every command runs in one tenant's scope (`TenantConsole`): the one
`--tenant=<slug>` names, the system tenant without it; a slug no tenant has is exit 64.

## Repository map

```
bin/clavia                  console entry point
config/                     Mezzio entry files: config, container, pipeline, routes
public/index.php            HTTP entry point (PHP-FPM); public/auth/static/ served by Caddy
src/
  Domain/                   pure PHP: aggregates, value objects, policies, repository interfaces
    Shared/  Identity/  Client/  Connection/  ResourceServer/  Rbac/  Consent/
    OAuth2/  Oidc/  Authentication/  Audit/  Claims/  Webhook/  Provisioning/  Authorization/
    Tenancy/  Organization/  Branding/
  Application/              use cases, by context, and the technical ports
    OAuth2/  Oidc/  Authentication/  Management/  Connection/  Clients/  Audit/
    Event/  Secrets/  Development/  Tenancy/  Port/
  Adapter/
    Primary/                what calls the application
      Http/{OAuth2,Oidc,Auth,Management,OpenApi,Scim,Shared}/   Cli/
    Secondary/              what the application calls
      Persistence/{PhpDb,Migrations}/  Redis/  Signing/{Postgres,Remote,Jose}/
      Crypto/  Mail/  Http/  IdentityProvider/  Events/  System/  Authorization/ (OpenFGA)
  Configuration/            the typed CLAVIA_* settings
  Bootstrap/                composition root: ConfigProvider and one factory per service
templates/                  server-rendered pages: layout/, auth/, error/, partial/
translations/               what a person reads, one ARB catalogue per language (en.arb the source)
migrations/                 NNNN_name.sql, forward only
docs/openapi/               management-api.yaml, the Management API's contract; authorization-api.yaml, the Authorization API's
test/e2e/                   the end-to-end stack: compose, up.sh, verify.sh (docs/design/end-to-end-scenarios.md)
docs/site/                  the published API references: Scalar over both documents, and the guides (docs.yml)
docs/guides/                the guides, for callers: tokens, scopes, errors, paging, DPoP, registration, fine-grained authorization, tenants
docs/SECURITY-REVIEW.md     review of every adapter against the invariants
docs/RELEASING.md           how a release is made: changelog, version, tag, the Release workflow
docs/PRODUCTION.md          how a release is run: hosts, TLS, secrets, keys, first start, backups, upgrades
deploy/compose/             production on one host: compose.yaml, the scheduler, the settings to fill in
deploy/helm/clavia/         production on Kubernetes; files/Caddyfile is the production Caddyfile of both
CHANGELOG.md                what each release changed, for operators
conformance/                OpenID Foundation conformance: results and how to run them
test/{Unit,Integration,Acceptance,Support}/
docker/php/                 the PHP-FPM image: `development` (default) and `production` (published for amd64 and arm64)
.claude/                    the ticket-* skills and board.sh, which move work through the backlog
.github/                    CI, the release workflow, the @claude workflow, issue forms, the pull request template
Caddyfile, docker-compose.yml, setup-ssl.sh, Makefile
```

## Architecture

### The hexagon

Three rings. Dependencies point inward only, and nothing in an inner ring knows an outer one
exists.

```
            primary adapters                                  secondary adapters
 ┌──────────────────────────────┐                    ┌──────────────────────────────┐
 │ Http: handlers, middleware,  │                    │ Persistence (phpdb-pgsql)    │
 │   server-rendered pages      │                    │ Redis stores                 │
 │ Cli: console commands        │                    │ Signing (postgres, KMS…)     │
 └──────────────┬───────────────┘                    │ Crypto, Mail, HTTP client,   │
                │ calls                              │ events, clock, random        │
        ┌───────▼────────────────────────────┐       └──────────────▲───────────────┘
        │ Application                        │                      │ implements
        │   use cases                        │──── outbound ports ──┘
        │   ┌────────────────────────────┐   │
        │   │ Domain                     │   │
        │   │ aggregates, value objects, │   │
        │   │ policies, domain events,   │   │
        │   │ repository interfaces      │   │
        │   └────────────────────────────┘   │
        └────────────────────────────────────┘
```

Two namespaces sit outside the rings. `Clavia\Configuration` is the typed settings: plain data
with no dependency, readable by adapters and the composition root but never by the domain or
the application, which receive the values they need as constructor arguments.
`Clavia\Bootstrap` is the composition root: the only code that reads the container, and the
only code allowed to import every layer.

### Hexagonal architecture — the rules

A violation is a build failure, not a review comment.

1. **The domain imports nothing** outside `Clavia\Domain` and PHP's core: no PSR interface,
   no vendor class, no `new DateTimeImmutable()` for "now", no `random_bytes()`, no
   `getenv()`. Time and randomness arrive through the `Clock` and `RandomSource` ports in
   `Domain\Shared`.
2. **The application imports the domain only.** A use case receives scalars and value
   objects and returns a result, or throws a domain exception. It never sees a PSR-7 request,
   a cookie, an SQL row or an HTTP status.
3. **Repository interfaces live with their aggregate in the domain.** Technical ports live in
   `Application\Port`. Ports speak the domain's language and express intent, never mechanism:
   `lockForRedemption(Digest)`, not `selectForUpdate()`.
4. **Adapters never call each other.** A handler does not touch a repository or Redis; a
   repository does not sign tokens. A cross-cutting need goes through a use case or a port.
5. **Primary adapters translate.** A handler parses and validates the transport shape, calls
   one use case, and maps the result or exception to a response. Protocol decisions (which
   OAuth error, whether consent is needed, how scope narrows) belong to the domain or the
   application. Encoding them (redirect or JSON, `WWW-Authenticate`) belongs to the adapter.
6. **The composition root is the only place that knows everything.** Wiring lives in
   `Clavia\Bootstrap` and `config/`; nothing else in `src/` reads the container.
7. **Transactions are an application concern.** A use case that must be atomic wraps itself in
   `TransactionManager::transactional()`; the adapter decides what that means.
8. **Domain objects are immutable where they can be** (`readonly`, `clone with`), always valid
   (named constructors enforce invariants), and never anaemic: a rule lives on the aggregate
   that owns its data.
9. **Each port has an in-memory double** in `test/Support/Fake`, and each real adapter passes
   the same contract suite as its double.

### Enforcement

- **deptrac** (`deptrac.yaml`): layers Domain, Application, PrimaryAdapter, SecondaryAdapter,
  Configuration, Bootstrap, and a Vendor layer that Domain, Application and Configuration may
  not touch. The two kinds of adapter never depend on each other. A new vendor namespace joins
  the Vendor layer; an exception to the ruleset needs a note here.
- **`DependencyRuleTest`** checks the `use` statements of `src/Domain`, `src/Application` and
  `src/Configuration`: the cheap, unarguable version of rules 1 and 2.
- **Psalm** level 1 with no baseline, its taint analysis included (`psalm.xml` suppresses three
  taint kinds under `test/` only, whose inputs are the answers of the stack a test drives);
  **PHPCS** PSR-12. Every PHP extension the code calls is named in `composer.json`.

### Composition root and request lifecycle

- **HTTP**: `public/index.php` builds the container (`config/container.php`,
  laminas-servicemanager), pipes the middleware (`config/pipeline.php`) and the routes
  (`config/routes.php`), runs the request, then calls `fastcgi_finish_request()` and runs the
  deferred tasks (`System\AfterResponseTasks`), each in the scope of the tenant that deferred it. It sets, whatever php.ini says, `display_errors` off
  and `default_mimetype` empty: a response with no content says no `Content-Type` (`EntryPointTest`).
- **The pipeline**: `ErrorHandler` → `TenantMiddleware` → `AuditContextMiddleware` → routing →
  `MetricsMiddleware` → 405 → dispatch → 404. `TenantMiddleware` runs the rest in the scope of the
  tenant the host names (see [Tenants](#tenants)); a host no tenant has is a bare `404` before routing. There is no implicit `HEAD` or `OPTIONS`: a route answers the methods it lists. Mezzio's
  `ImplicitHeadMiddleware` is absent on purpose, because it would answer `HEAD
  /oauth2/authorize` by running the handler, which mints a code.
- **Per-surface authentication** is attached to route groups in `config/routes.php`, never
  piped globally. `ManagementApiMiddleware` fronts every `/api/v1/*` route.
- **Services**: `Bootstrap\ConfigProvider` maps each service to one factory class in
  `Bootstrap\Container`. No closures in configuration, no autowiring, no service location.
  Console commands are listed in `ConfigProvider::CONSOLE_COMMANDS`; event subscribers in
  `ConfigProvider::EVENT_SUBSCRIBERS`.
- **Settings**: `Configuration\Settings` is a readonly class whose constructor parameters *are*
  the `CLAVIA_*` variables (`rootDomain` ⇄ `CLAVIA_ROOT_DOMAIN`). `Settings::fromEnvironment()`
  coerces, bounds-checks (`#[Range]`) and cross-checks them. `Bootstrap\EnvironmentVariables`
  merges the process environment over `.env`.
- **Errors**: PHP runs with `error_reporting(E_ALL)`, and the pipeline turns every warning and
  notice into an exception. An uncaught error is logged (monolog to stderr) under a 12-character
  reference sent in `X-Error-Reference`, and the client gets a bare 500 that describes nothing,
  in every environment.
- **Connections are lazy.** Building the container opens neither PostgreSQL nor Redis, and
  `/healthz` touches neither.

## Hosts, surfaces and storage

### Hosts

Clavia never hard-codes a domain. `CLAVIA_ROOT_DOMAIN` names it, and every host is derived from
it. Two hosts must exist wherever Clavia runs, and their separation is a security property:

- **`auth.{domain}`**: OAuth 2.1, OpenID Connect and the sign-in pages. The session cookie is
  host-only (no `Domain` attribute), and no script runs on this origin but the one module a page
  that needs it loads (passkeys). Credentials are typed and tokens minted here, and nothing else
  shares it.
- **`management.{domain}`**: the Management API at `/api/v1/*`, SCIM at `/scim/v2/*`, the
  Authorization API at `/access/v1/*`, and the dashboard at `/dashboard`. Keeping it apart means an XSS on the sign-in UI cannot reach the administrative
  session, and the reverse.

There is no `api.{domain}`: the Management API is a path on the dashboard's origin, so the
dashboard's calls need no CORS. That does not change who may call it: any client holding a
valid access token. In development the domain is under `.test` (`clavia.test`), which RFC 6761
reserves and every resolver answers from `/etc/hosts`. Never `.local`, which macOS resolves
through Bonjour at seconds per lookup, and never a real suffix such as `.dev`.

**Caddy** terminates TLS (mkcert in development, a wildcard for `*.{domain}`), serves
`public/auth/static/*` itself, sends everything else on `auth.*`, and `/api/v1/*`, `/scim/v2/*` and
`/access/v1/*` on `management.*`, to PHP-FPM (all three answer `404` on `auth.*`, and PHP refuses them
there too: `ManagementHost`)
(`index.php` is the only script it runs), and reverse-proxies `/dashboard` to
`CLAVIA_DASHBOARD_UPSTREAM` with the `Host` header kept. No `X-Forwarded-*` header is trusted
unless `CLAVIA_TRUSTED_PROXIES` names the proxy, and the host never comes from a header: the `Host`
header only selects a tenant among the hosts Clavia derives, and nothing is built from its text. In
production (`deploy/helm/clavia/files/Caddyfile`, for Compose and Helm alike) Caddy is the edge with
ACME, or plain HTTP behind an Ingress whose `X-Forwarded-For` it alone believes
(`CLAVIA_CADDY_TRUSTED_PROXIES`), passing `{client_ip}` as `REMOTE_ADDR`; a host no tenant has gets no certificate (`404` behind an Ingress), and
PHP's `/healthz` is on `:8081` for probes, with `/metrics` and Caddy's `/tls/ask`. `DeploymentKitTest` fails when the two Caddyfiles part on a
security rule, a scheduled command is missing from a kit, a release's version is not everywhere, or a
Compose file (development, end to end, production) runs OpenFGA otherwise than the others: one pinned
image, migrated first, its own database, the preshared key, caches and playground off, no port
published. The production kit runs it only under the `fga` profile; the chart names an external one
(`env.CLAVIA_FGA_URL`, the key in its Secret), as it does PostgreSQL and Redis.

### Tenants

Built (`docs/design/multi-tenancy.md`, #27, milestone 0.17; organisations and the rest in its part 2,
`docs/design/multi-tenancy-organisations.md`): one instance serves several isolated tenants, each its own
OpenID provider. Today's deployment is the **system tenant**: no slug,
the hosts above, its issuer unchanged (`CLAVIA_ISSUER_URL`, `CLAVIA_WEBAUTHN_RP_ID` and
`CLAVIA_MANAGEMENT_API_IDENTIFIER` are its own). Every other tenant has a **slug**, one DNS label
(`TenantSlug`: 3 to 40 of `a-z0-9-`, no `xn--`, never a reserved label such as `auth`, `management`,
`www`), never changed, and is served at `auth.{slug}.{domain}` and `management.{slug}.{domain}`,
its issuer, WebAuthn origin and relying party id derived from them (`TenantHosts`).

- **Resolution** (`ResolveTenant`): the request URI's host, lower-cased, compared exactly with the
  system tenant's hosts (and its issuer's), or `auth.`/`management.` + a slug of an existing tenant +
  the root, or, with custom domains on, a domain verified for a tenant (*Custom domains* below); a trailing dot, an extra
  label or a label no slug can be names nothing. The system tenant
  is known without reading the database. The internal listener (`CLAVIA_LISTENER=internal`) serves
  the instance, not a tenant: `/healthz` and `/metrics` run in no scope.
- **The scope** (`Application\Tenancy\TenantScope`): the edge (`TenantMiddleware`, `TenantConsole`)
  runs the work in `within(TenantIdentity, callable)`; use cases, repositories and stores read
  `current()` and `hosts()`, which throw `NoTenantInScope` outside a scope. Scopes nest only to the
  same tenant or from the system tenant's. A plain class, so secondary adapters may read it.
- **The addresses** (#480): whatever writes a URL, names an audience or checks an origin asks
  `Application\Tenancy\CurrentHosts` (the scope, `TenantScope::hosts()`) for the tenant's `TenantHosts`
  **when it needs them**, never once when it is built: a service is shared by every tenant a worker or
  the console takes in turn. The issuer, discovery, the endpoints a DPoP proof names, the Management and
  Authorization APIs' audiences and realms, the SCIM base URL, the WebAuthn relying party
  (`RelyingParties::current()`), the SAML service provider's URLs, the certificates' names, the pages'
  footer: all the tenant's. `Settings` keeps only what configures the system tenant (`issuerUrl`,
  `webauthnRpId`, `managementApiIdentifier`, read by `InstanceAddressesFactory`). A test outside a request
  reads `Fake\FixedHosts`, or runs in the system tenant's scope (`AcceptanceTestCase::inSystemTenant()`,
  as the console does). The machine planes (`/api/v1`, `/scim/v2`, `/access/v1`) answer on the tenant's
  management host alone (`ManagementHost`, a bare `404` elsewhere); the error page is rendered in the
  scope of the tenant its request's host names (`ErrorResponseGenerator`).
- **Storage**: `tenants` (`0070_tenants`), the system tenant's row with the fixed id
  `00000000-0000-4000-8000-000000000000`, readable by everyone, written only from the system tenant's
  scope (row-level security); `clavia_current_tenant()` reads the connection's `clavia.tenant_id`. The
  domain's aggregates carry no tenant: a tenant is the world a use case runs in.
- **Two database roles** (#481, §3): the **owner** creates the tables and runs the migrations alone
  (`CLAVIA_DATABASE_MIGRATION_URL`, or `CLAVIA_POSTGRES_USER`/`_PASSWORD`); the **application's role**
  (`CLAVIA_DATABASE_URL`, or `CLAVIA_POSTGRES_APP_USER`/`_APP_PASSWORD`, `clavia_app`) owns nothing, so every
  policy binds it. The settings refuse one role for both; `db:migrate` refuses a missing application role,
  then grants it rows' privileges (tables, sequences, default privileges; never `schema_migrations`) on every
  run; creating it is the operator's (docs/PRODUCTION.md §3.1; the Compose files' `db` runs
  `docker/postgres/application-role.sh` on a new volume). The owner's credentials reach the migrations
  alone: the production Compose kit blanks them in `php` and `scheduler`, the chart gives
  `migrations.existingSecret` to the migrate Job only. `Database::application()` follows the scope (it
  sets `clavia.tenant_id` before a statement when the scope's tenant is not the connection's, to nothing
  outside a scope, and forgets what it set when a transaction rolls back, which undoes it) and refuses, at
  its first statement, a superuser, a `BYPASSRLS` role or one owning a table, a member of the owner's role
  included (`RowSecurityBypassed`). `Database::owner()` is the migrations', and nothing else's.
- **Every table is a tenant's** (#482 to #486, `0071_tenant_ids`), but `tenants` and `schema_migrations`:
  `tenant_id NOT NULL` referencing `tenants` (deleting a tenant deletes its rows), defaulting to
  `clavia_current_tenant()`; every primary key, unique constraint and unique index led by `tenant_id`, under
  its own name (so the same address, client id, role name or API identifier is free in each tenant, and "one
  active key" is one per tenant); every foreign key `(tenant_id, …) REFERENCES parent (tenant_id, …)`, so no
  row references another tenant's; row-level security and one policy, `tenant_isolation`
  (`tenant_id = clavia_current_tenant()`, `USING` and `WITH CHECK`). `TenantIsolationSchemaTest` holds every
  table to these rules, a new one included. **Adapters name their tenant too** (the second wall, §2): a
  statement saying `:tenant` gets the scope's tenant from `Database` (`Database::TENANT`; outside a scope it
  fails before it is sent), `Search` leads with it, joins and subqueries match on `tenant_id`, `ON CONFLICT`
  names the rebuilt key (`(tenant_id, id)`), an insert takes the column's default. Worker claims, purges and
  limits (twenty webhooks, the open-registration ceiling) are each tenant's. `TenantIsolationContract` holds
  the adapters and their doubles to it (`TenantPartitioned` keeps a double's arrays apart per tenant).
- **The lifecycle** (#488, docs/guides/tenants.md): `CreateTenant`, `ReadTenants`, `RenameTenant`, `DeleteTenant`, from
  the system tenant's scope alone (`SystemTenantRequired` elsewhere). The Management API's `/api/v1/tenants`
  (`create|read|update|delete:tenants`, `ManagementPermission::isTheSystemTenants()`) exists on the system tenant's
  management host alone: `ManagementApiMiddleware` answers `404` before credentials on any other (`TenantHosts::$system`),
  and `RegisterManagementApi` defines those scopes on the system tenant's API only, so no other tenant's token can carry
  them. Creating is one transaction: the row and `TenantCreated` in the system tenant's trail, then `TenantSetUp` in
  the new tenant's scope (the built-in connections, its Management API and, with `CLAVIA_FGA_URL`, its Authorization
  API, its signing, encryption and SAML keys, a bootstrap machine client granted every permission of its Management
  API, and an optional administrator with no password and an `Administrator` role), recorded in the new tenant's trail
  as the system's acts (`AuditContext::asTheSystem()`); after the commit the administrator is invited from the new
  tenant (`SendPasswordLink`, `invitation` `sent` or `failed`). A slug refused is `422` at `/slug`, a taken one `409`.
  Deleting reads the tenant's stores in its scope, deletes its row (every row of it follows by cascade) and
  `TenantDeleted` in one transaction, then the stores, best effort; the system tenant is `409`. `seed-dev` makes `acme`
  (`SeedDevelopmentTenant`). Unit tests wire them over the doubles with `test/Support/TenantLifecycle`.
- **The dashboard's client in every tenant** (#510, `docs/design/multi-tenancy-organisations.md` §2, §5.7):
  `RegisterDashboardClient` makes or brings back, in the tenant in scope, `clavia-dashboard`: first-party,
  confidential, the code flow and refresh tokens, its redirect, post-logout, back-channel logout (`sid`) and
  sign-in restart URIs on that tenant's management host under `/dashboard`, authenticated by the dashboard's key
  (`private_key_jwt`, `jwks_uri` = `CLAVIA_DASHBOARD_JWKS_URI`; unset, nothing is made and `DashboardClientDeclined`).
  `TenantSetUp` makes it with a new tenant; `dashboard:register` (`RegisterDashboardClients`) in every tenant but the
  system one, whose client keeps its secret until `--include-system` moves it, once a dashboard that signs in by key
  runs (the design's two-step upgrade); `seed-dev` runs it. One key opens every tenant's client: an assertion names the
  tenant it is for (`aud`), so it counts there alone.
- **Organisations** (#511, `docs/design/multi-tenancy-organisations.md` §2, part 2's first slice): a tenant's companies
  and who belongs to them, through the Management API (`/api/v1/organizations`, `…/members`,
  `/api/v1/users/{user_id}/organizations`; `read|create|update|delete:organizations`, on every tenant's Management
  API). Use cases in `Application\Management\Organizations`; recorded by the directory trail
  (`organization.created|updated|deleted|member_added|member_removed`); a membership changed again records nothing.
  **Roles within one** (#512): the tenant's roles given to a member for that organisation alone
  (`organization_member_roles`, migration `0074`, referencing the membership, so leaving takes them):
  `RoleRepository::assignIn()`, `unassignIn()`, `rolesIn()`, and `rolesOf()`/`permissionsHeld()` taking an optional
  organisation (one SQL subquery, `HELD`, for both); `…/members/{user_id}/roles` (`read:roles`, `update:roles`),
  `GET /api/v1/users/{user_id}/permissions?organization=`. `RoleGiven`/`RoleTaken` name the organisation; the trail says
  it, the identity feed skips them (§10, question 2). **Authorizing for one** (#513, §5.1): a client's
  `organization_usage` (`OrganizationUsage`: `deny` by default, `allow`, `require`; operators only, migration `0075`)
  says whether its requests name one, `organization` (an id or a name, read by `ReadRequestedAccess` at authorize, PAR
  and device code; `invalid_request` under `deny` or for none); after step-up only a member is answered
  (`access_denied`); under `require` with none named the person chooses at `/auth/organization` (`OrganizationChoices`:
  the request held as a pushed request under a handle the browser never sees, a request not pushed included, the choice
  written into its parameters there, `LoginState::$organizationChoice`), a device must name one. Roles are counted
  within it, consent is per organisation (`user_consents.organization_id`), and the code, the refresh family and every
  access token carry it (`organization_id`, cascading with the organisation): `org_id`, `org_name` in the ID token,
  JWT access tokens, introspection and userinfo (reserved names); `UserScope` asks the membership again at every
  issuance, introspection and userinfo at every call; no request for a system API names one. **In fine-grained
  authorization** (#514): `organization` is a reserved type (`member: [user]`); the identity feed writes
  `organization:<id>#member@user:<id>` in the store of every API whose model declares it (`MemberAdded`,
  `MemberRemoved`, `OrganizationDeleted`; migration `0076` lets the outbox name `organization:`, and refuses a stored
  model declaring a type of that name), and the facts gain `organizations`, the person's ids. The whole-store pass is
  Clavia's word on the type: it reads every `organization` relationship (`DecisionEngine::readByType()`, the whole
  store read) and deletes what Clavia does not vouch for.
- **A tenant's branding** (#515, §2 *Branding*, §5.2): a display name (`BrandName`), an accent colour (`AccentColor`'s
  rules), a page background per colour scheme (`PageBackground`, refused unless the pages' ink keeps 4.5:1 on it,
  `Contrast`) and a logo (`Logo`, `ClientLogo`'s rules, which it now holds), each optional (`Branding`), in
  `tenant_branding` (migration `0077`, one row per tenant: its own table, since `tenants` is written from the system
  tenant's scope alone), through the Management API (`/api/v1/branding`, `…/logo`; `read|update:branding`, on every
  tenant's Management API; `branding.updated` naming the fields). Every page of the tenant wears it, error pages
  included (`DescribeBranding::page()`, Clavia's own outside a scope): `EffectiveBranding::of()` takes the levels in
  `BrandingLevel`'s order (the tenant, then the application), the name and logo of the last level that has one, and
  every level's stylesheet linked in order, so the application's colours win one by one and the tenant's background
  stays; the tenant's name is never put in a heading. Its files are `/auth/branding/tenant.css` (`--ground` per
  scheme beside the accent's properties) and `/auth/branding/tenant-logo`, one segment so no client id can be one.
  **An organisation's** (#516): its colours and logo (`Branding`, the tenant's shape) in `organization_branding`
  (migration `0078`, cascading with it; `OrganizationBrandingRepository`), its name its display name; through
  `/api/v1/organizations/{organization_id}/branding` and `…/logo` (the same scopes, the trail's target the
  organisation). The last level, over the application's: a page wears it once its request names the organisation
  (`HeldRequests`: the `organization` its resumption address or the pushed request it refers to names, by id or name;
  a pending consent's recorded one), from `/auth/branding/organizations/{organization_id}/style.css` and `…/logo`.
  **A tenant's own stylesheet** (#517, §2 *Custom CSS*, §5.3): `PUT|GET|DELETE /api/v1/branding/css` (`SetCustomCss`),
  CRLF read as LF, then over 32 KiB, a backslash, a unicode range (`U+`) or any control character but a tab refused unread
  (`CustomCssPolicy::beforeParsing()`), then parsed strictly through
  `StylesheetParser` (`SabberwormStylesheetParser`, sabberworm/php-css-parser), what it cannot read and every at-rule,
  function and `!important` outside the allowlist, an at-rule prelude holding a quote, brace, semicolon or comment, a
  value's word that is neither a name nor an operator, and a string or selector holding a brace, semicolon, `@` or
  comment, refused at once (`422`, each at `/css` with its `line`); the text written out is parsed again and must write out the
  same and pass (`readsTheSame()`), and is kept (`CustomCss`, `tenant_branding.custom_css`, migration `0079`), never
  as sent. Served at `/auth/branding/tenant-custom.css` inside `@layer tenant`, linked last, **never on a page carrying
  a notice or a decision** (the layout looks for `data-clavia-notice`, on the notice's partial, and
  `data-clavia-decision`, on the consent screen's and a device's approval's decision forms and the scopes' partial). `auth.css` declares the layers
  (`clavia, clavia-branding, clavia-protected, tenant`): Clavia's rules in `clavia`, the branding stylesheets'
  properties in `clavia-branding`, and `clavia-protected` keeps the notices visible with `!important` and literal
  colours, which a later layer's declarations never undo (CSS Cascade 5 §6.4). The classes and custom properties the
  guide *Branding* lists are a public contract (`StylesheetContractTest`).
- **Custom domains** (#518, `docs/design/multi-tenancy-organisations.md` §2 *Custom domains*, §5.4, docs/guides/custom-domains.md):
  a tenant's sign-in pages and endpoints on a host of its own, with `CLAVIA_CUSTOM_DOMAINS` on (and
  `CLAVIA_CUSTOM_DOMAIN_TARGET`, the `CNAME` target operators are told). `Domain\Tenancy\CustomDomain` (a
  `CustomDomainName`, a challenge, verified, failing since, lapsed), in `tenant_domains` (migration `0080`, the tenant's
  rows): added pending (`POST /api/v1/custom-domains`, `read|create|delete:custom_domains`; a name under the root `422`,
  one another tenant's domain serves `409`, twenty a tenant at most, counted under `holdTheSet()`), verified when its
  `TXT` record `_clavia-challenge.<domain>` holds the challenge (`…/verify`, through the port `DnsTxtRecords`,
  `SystemDnsTxtRecords` on PHP's resolver; not found `409`), looked for again daily by `domains:check`
  (`CheckCustomDomains`, a worker) and lapsed after seven days missing (`custom_domain.lapsed`, by the system). A
  domain serves one tenant at a time: a unique index across tenants on the domains serving (`uq_tenant_domains_serving`,
  `TenantIsolationSchemaTest`'s one exception), and `clavia_tenant_served_at()`, a function of the owner's answering a
  serving domain's tenant alone, which `ResolveTenant` asks before any scope (custom domains on only), the tenant then
  entered as reached there (`TenantIdentity::reachedAt()`). **Each host is an issuer of its own** (§10, question 1):
  `TenantHosts::of()` gives a tenant reached at a domain that domain as its sign-in host, issuer, origin and relying
  party (its management host and APIs stay its own), and `CurrentHosts::hostsFor()` another host's. What crosses
  requests records the host it was made on (`customDomain`, null for the tenant's own: authorization codes, refresh
  families and access tokens, columns `custom_domain`; pushed requests, device requests and sessions, in Redis) and is
  used there alone: a code is `invalid_grant` elsewhere (spent), a family elsewhere spends nothing, a `request_uri` or a
  device code is unknown elsewhere, a session resolves on its host alone (`wasIssuedOn()`, `wasPushedOn()`,
  `wasRequestedOn()`, `wasMadeOn()`); introspection's `iss` and a logout token's are the recorded host's. At the edge,
  the tenants' site serves any other host with the sign-in host's rules only when Caddy's `CLAVIA_CUSTOM_DOMAINS` is
  `true` (`import other_hosts_{$CLAVIA_CUSTOM_DOMAINS:false}`), and `/tls/ask` answers a verified domain.
- **The workers** (#489, §5.2): `jobs:run`, `webhooks:deliver`, `fga:sync`, `clients:purge-unused`, `audit:purge` and
  `domains:check`
  serve the tenant `--tenant` names, with their own budget; without it, every tenant (`Cli\TenantWorker`, through
  `Application\Tenancy\EveryTenant`): by id, each in its own scope, within one budget for the run (50 s, 600 s for the
  daily purges) whose deadline each use case is handed (`$until`), starting where the last run said
  (`TenantRotation`, Redis `worker-rotation:<worker>`, the instance's): the first tenant a run ran out of time for, or
  after a complete run the one after its first, so each goes first in turn. A tenant's failure is logged by tenant id
  (what was thrown in the log, the id alone on stderr), the others served, and the command exits 1. Results add up
  (`JobsRun::plus()`, `WebhooksDelivered`, `FeedSynced`, `PurgedRegistrations`). A test building a worker command
  over doubles takes `TestTenancy::worker()`.
- **The edge** (#490, §6.4): both Caddyfiles keep each kind of host's rules in one snippet, `(auth_host)` and
  `(management_host)`, imported by the system tenant's two named sites and by one catch-all site for every
  other tenant's hosts (`@auth host auth.*.{root}`, `@management host management.*.{root}`: a site address takes a
  wildcard in its first label only), whose certificate is got **on demand** at the first handshake, after Caddy
  asks `GET /tls/ask?domain=` on its internal listener (`TlsAskHandler`: `200` for a host `ResolveTenant::byHost()`
  knows, `404` otherwise and on every public host, where Caddy refuses it too). `strict_sni_host on`: a request
  naming another host than its handshake is `421`. Any other host gets no certificate (the handshake fails), or
  `404` behind an Ingress. `/dashboard` is served on every tenant's management host, the dashboard signing in with that
  tenant's issuer (clavia-dashboard#267). Development issues tenants' certificates from Caddy's local CA (`tls internal`), from the intermediate
  `setup-ssl.sh` makes under a tenants' root of its own (mkcert's root is `pathlen:0`), installed with mkcert, the
  root's key deleted, both name-constrained to the domain, the intermediate and its key in
  `~/.local/share/clavia/tenants-ca`, which Caddy alone mounts; the end-to-end stack from a name-constrained CA of
  its own, which `up.sh` makes (`.work/tenants-ca`, Caddy alone) and adds to `.work/rootCA.pem`. The chart's
  Ingress lists each tenant (`ingress.tenants`: its slug and certificate Secret). `DeploymentKitTest` holds both
  Caddyfiles to it.
- **Redis and OpenFGA** (#487): Redis keys of tenant state lead with the tenant id, and the counters per
  client address are the instance's by name (see [Redis](#redis)); an API's OpenFGA store is named
  `clavia-<tenant id>-<rs id>` when it is made.
- **Keys per tenant** (#485): each tenant's signing, encryption and SAML keys are its own rows, so its JWKS
  and metadata name its keys alone. With a remote backend the provider's keys are the system tenant's, and
  every other tenant's are `postgres` (`PerTenantTokenSigner`, `PerTenantEncryptionKeys`,
  `PerTenantServiceProviderKeys`, chosen at each call; `Settings::warnings()` says so). **Who keeps a
  tenant's keys** is decided per tenant too (#495, `Application\Tenancy\KeyCustody`): on a remote backend the
  key stores refuse the system tenant's (`CustodialSigningKeyStore`, `CustodialEncryptionKeyStore`,
  `CustodialServiceProviderKeyStore`, `KeysAtTheProvider`) and the key endpoints answer it `409`, while every
  other tenant lists, prepares, rotates and revokes its own, through its Management API and `--tenant`.
  **Or at the provider** (#519, `docs/design/multi-tenancy-organisations.md` §2, §5.5): the system tenant's
  operators name another tenant's keys at the instance's provider, by usage (`KeyUsage`: `signing`, `encryption` on
  `CLAVIA_SIGNING_BACKEND`'s provider, `saml_signing`, `saml_encryption` on `CLAVIA_SAML_KEY_BACKEND`'s; each
  `KeyReferences`, active, next, retired), `PUT|GET /api/v1/tenants/{tenant_id}/keys` (`update|read:tenants`,
  `SetTenantKeys`), in `tenant_key_references` (migration `0081`: the system tenant's scope alone writes, a tenant reads
  its own, one reference and one key one tenant's across the instance, `uq_tenant_key_references_reference` and
  `uq_tenant_key_references_key`; an instance table of `TenantIsolationSchemaTest`). A key is known by its public half's
  RFC 7638 thumbprint, never by its reference, which a provider spells several ways: the system tenant's keys and the
  tenant's other usages are compared by it. Refused: the system tenant (its keys are the settings'), a `postgres` backend, a
  reference the settings name (`409`); a SAML pair that is not one (`422`); each new reference checked at the
  provider first (`KeyReferenceCheck`, `ProviderKeyReferenceCheck`: the form as at boot, an RSA public half of 2048 bits
  or more, a signature made and verified; `422` at its member, never repeating it). `TenantProviderKeys` builds the
  tenant's `RemoteTokenSigner`, `RemoteEncryptionKeys` and `RemoteServiceProviderKeys` from its rows at each call,
  through `RemoteKeyFactory` (`Bootstrap\ProviderKeyFactory`, the instance's credentials), and the `PerTenant*`
  adapters use them before the tenant's rows; `KeyCustody` answers per tenant and usage. A usage at the provider stays
  there: its rows are no longer used, with no grace (pre-1.0, the maintainer's call).

### Six surfaces, six authentication mechanisms

| Path | Purpose | The caller proves itself with |
|---|---|---|
| `/oauth2/*` | Authorization server: authorize, token, introspect, revoke, device | Client credentials, PKCE |
| `/oidc/*`, `/.well-known/*` | Discovery, JWKS, userinfo, logout | A bearer token, or nothing |
| `/auth/*` | Sign-in, second factor, consent, device approval, sign-out | The browser session cookie |
| `/api/v1/*` | Management API | A bearer access token for the Management API |
| `/scim/v2/*` | SCIM 2.0 provisioning (RFC 7644), for directories | A provisioning token, as `Authorization: Bearer` |
| `/access/v1/*` | The Authorization API: an API's relationships, and AuthZEN decisions | A bearer access token for the Authorization API, from a client speaking for that API |

Keeping them apart is the central design constraint. The failure to avoid is authenticating
`/api/v1/*` with the `/auth/*` session cookie: the Management API is a machine plane, reachable
only with an access token, and the dashboard is an OAuth client like any other. A provisioning
token reaches `/scim/v2` alone, and a Management API token never does. A token for the Authorization
API reaches `/access/v1` alone, and only the store of the API its client speaks for.

### Storage split

- **PostgreSQL** holds whatever must survive a restart, be audited, or be consumed exactly
  once: users, clients, APIs, roles, connections, consents, authorization codes, access and
  refresh tokens, signing keys, the audit trail.
- **Redis** holds short-lived material: browser sessions, sign-in throttling, pending second
  factors, sign-in and consent handles, outbound social-login state, device and user codes,
  passwordless challenges, verification and reset links, WebAuthn ceremonies, nonces, cached JWKS
  and public keys.
- **OpenFGA** (beside Clavia, its own PostgreSQL) holds the relationship graph of fine-grained
  authorization: one store per API, its models and its tuples. Nothing of the graph is kept in
  Clavia's database.

Authorization codes and refresh tokens look like Redis material and deliberately are not:
single use needs a `SELECT … FOR UPDATE`, and replay detection must outlive any sensible TTL.

Each of the three keeps tenants apart ([Tenants](#tenants)): in PostgreSQL every table but `tenants` and
`schema_migrations` has a `tenant_id` and row-level security, read and written by an application role that owns
nothing and bypasses no policy, the owner's role running the migrations alone; in Redis a tenant's state is keyed
by its id; in OpenFGA each API's store is named with its tenant's.

## The domain

One namespace per bounded context under `src/Domain`, each with its own aggregates, value
objects, repository interfaces, and an `Event` namespace for its domain events.

| Context | Holds | Key rules |
|---|---|---|
| `Shared` | `Clock`, `RandomSource`, `SecretGenerator`, `Digest`, `Scope`/`ScopeSet`, `Audience`, `Url`, `UuidId`, `Base64Url`, `PageRequest`/`Page`, `InvalidValue`, `AlreadyExists`, `DomainEvent` | Secrets are 43-character tokens; codes and tokens are stored as their SHA-256 `Digest`; URLs are kept byte for byte and compared exactly |
| `Identity` | `User`, `UserQuery`, `Profile`, `AppMetadata`, `PasswordPolicy`, `ExternalIdentity`, `AssertedIdentity`, `AccountLink` | Every account belongs to one connection; an address is unique within it; a changed address is unverified; an emailed link dies with the address or password it was issued against; when the password was last set (`password_changed_at`) moves only when one is chosen (sign-up, an operator, a reset, an import's hash), never at a rehash (`rehashPassword()`), and goes with it; application metadata is a JSON object only operators write (16 KiB, five levels, keys sorted), replaced whole |
| `Client` | `Client`, `ClientId`, `ClientType`, `ClientAuthMethod`, `GrantType`, `ResponseType`, `Ownership`, `BackChannelLogout`, `AccentColor`, `ClientLogo`, `InitiateLoginUri`, `ClientJwk`, `ClientJwks`, `Registration\InitialAccessToken` | Type, auth method and secret agree; the code flow needs a redirect URI; `client_credentials` needs a confidential client; `tpc_…` ids are third-party; an accent colour is `#` and six hex digits, its text colour and its link colour per `ColorScheme` worked out by WCAG contrast; a logo is PNG, JPEG or WebP by its content (never SVG), 16–1024 px a side, 256 KiB; a client's keys (`jwks`, docs/design/signed-authorization-requests.md), or the https URL it publishes them at (`jwks_uri`, `JwksUri`; never both), are public RSA (2048–8192 bits, an odd exponent of at most four bytes), EC P-256 or OKP Ed25519 keys, one to ten, 16 KiB, `kid`s unique, a private member refused (never stripped), only what a verification reads kept; a pinned `request_object_signing_alg` (`RequestObjectAlgorithm`: ES256, Ed25519, EdDSA, RS256, never PS256) is one a key suits; `require_signed_request_object` needs keys (either kind); what it encrypts its request objects with (`RequestObjectEncryption`: `request_object_encryption_alg`, `_enc` only beside it, which alone means `A128CBC-HS256`, OIDC Registration §2) |
| `Connection` | `Connection`, `ConnectionName`, `ConnectionStrategy` (database, social, OIDC, passwordless, SAML), `OidcSettings`, `BuiltInConnection`, `Saml\*` (`SamlSettings`, `SamlCertificate`, `SamlOptions`, `SamlRequestId`, `ServiceProviderKey[Set]`) | The default pool, social providers and `email` are switched, never created or deleted; only a pool takes sign-ups or requires a verified address; only an OIDC or SAML connection requires provisioning; a SAML connection, and only one, has SAML settings: 1 to 3 pinned RSA certificates, https endpoints |
| `ResourceServer` | `ResourceServer` (an API: `rs_…` id, audience, permissions, `AccessTokenFormat`, `UserAccess`, its `AuthorizationSettings`), `Permission`, `ClientGrant` (with its `SubjectType`) | A system API (the Management API, the Authorization API) can be renamed, never deleted, always enforces roles, and takes no fine-grained authorization; tokens are opaque unless the API takes JWTs |
| `Rbac` | `Role`, `GrantedPermission`, `RoleRepository` (also the assignments), `HolderCounts` | A person holds a permission only through a role; `permissionsHeld(user, API)` is the question issuance asks; how many hold each role of a page is one grouped count (`holderCounts()`, `user_count`, #431), never the holders read; `page(…, $resourceServer)` lists the roles granting a permission on an API; a role may be given within an organisation alone (`assignIn`), counted there by `permissionsHeld(user, API, organization)` and nowhere else; a **provisionable** role (one a SCIM group may grant) never holds a system API's permission, refused by the role and by a database trigger; an assignment is `by_hand` or a group's, and a group takes back only its own |
| `Consent` | `UserConsent`, `ConsentPolicy`, `PendingConsent` | `ConsentPolicy` alone decides who is asked |
| `OAuth2` | `AuthorizationCode`, `AccessToken`, `AccessTokenClaims` (RFC 9068), `RefreshToken` (families), `SignedAccessTokens` (a revocation's count, exact and estimated), `DeviceAuthorization`, `UserCode`, `CodeChallenge`/`CodeVerifier` (S256), `Prompt`, `MaxAge`, `OAuth2Error`/`ErrorCode`, `BearerTokenError`, `RequestObject\*` (`RequestObjectAlgorithm`, `RequestObjectClaims`, `RequestObjectRefusal`) | Single use, exact matching, rotation with replay revocation; a request object's claims are the request (`iss` and `client_id` the client, `aud` the issuer, `nbf`/`exp` within an hour, string parameters) |
| `Oidc` | `SigningKey`, `SigningAlgorithm`, `PublicJwk`, `Nonce`, `OidcScope`, `IdentityClaims`, `IdTokenClaims`, `LogoutTokenClaims` | One active key; retired keys stay published until their tokens expire |
| `Authentication` | `Session`, `AuthenticationMethod` (RFC 8176 `amr`), `AuthenticationLevel` (`acr`), `AuthenticationContext`, `LocalPath`, `LoginState`, `MfaChallenge`, `Mfa\*` (`Totp`, `RecoveryCode`, `MfaFactor`), `Passkey\*` (`Passkey`, `CredentialId`, `PasskeyRepository`, `WebAuthnChallenge`, `RelyingParty`…), `PasswordlessChallenge`, `PendingExternalSignIn` | Sessions have idle and absolute lifetimes and a `sid`; a TOTP step is spent once; a passkey's signature counter must grow (a synced passkey's stays at zero), and its eligibility for backup never changes |
| `Audit` | `AuditEvent`, `AuditEventType`, `Actor`, `AuditTarget`, `Outcome`, `AuditQuery`, `AuditLog` | Append-only; facts, never secrets |
| `Claims` | `ClaimName`, `ClaimSource`, `ClaimMapping`, `ClaimMappings`, `ClaimSubject`, `CustomClaims` | A custom claim never has a reserved name (registered, standard, or this server's), checked when saved and again at issuance; its source is the account (address, connection, profile, `app_metadata`, roles) or a constant, never the request; a source with no value leaves its claim out; at most twenty per API, no two reading nested metadata; 32 KiB per token, refused rather than cut |
| `Webhook` | `WebhookEndpoint`, `WebhookEndpointId`, `WebhookSecret`, `EventFilter`, `WebhookEndpointRepository` | An endpoint is https, at most twenty, listening to known audit event types or `*`; its secret (`whsec_`, 32 random bytes) is the server's, shown once, sealed (`webhook:<id>:secret`), never hashed; after a rotation the previous one signs beside it for a day |
| `Provisioning` | `ProvisioningToken`, `ProvisioningTokenId`, `ProvisioningTokenState`, `SubjectAttribute`, `ProvisioningTokenRepository`, `ScimUser`, `ScimFilter`, `ProvisionedAccount`, `ProvisionedAccountRepository` | A token is for one pool or enterprise connection and goes with it; shown once, kept as its digest; a day to two years, a year by default, flagged within thirty days; revoked, never changed otherwise |
| `Authorization` | `ObjectType`, `ObjectRef`, `Relation`, `SubjectRef`, `Tuple`, `AuthorizationModel`, `ReservedType`, `AuthorizationSettings`, `StoreId`, `AuthorizationModelId`, the identity feed's `FeedSubject`, `FeedEntry`, `IdentityFeedOutbox` | Held to OpenFGA's notation: no `:`, `#`, `@` or space where it would be read as another part; an object at most 256 characters and never the wildcard `*`; a model is schema 1.1 with distinct types, kept as its JSON text, declares `user`, and takes Clavia's types only in Clavia's shape (`user`, `client` with no relation; `role`, `group`, `organization` exactly `member: [user]`); a client speaks for one API at most, twenty per API; the engine's ids are ULIDs; the feed's entries name what to reconcile, never tuples |
| `Organization` | `Organization`, `OrganizationId`, `OrganizationName`, `OrganizationMetadata`, `OrganizationUsage` (on `Client`), `OrganizationRepository` (members included), the events `OrganizationCreated`, `OrganizationChanged`, `OrganizationDeleted`, `MemberAdded`, `MemberRemoved` | A tenant's own (`organizations`, `organization_members`); an id `org_…` that never changes, a name (a lower-case label, 1 to 50 of `a-z0-9-_`) unique in the tenant, a display name (1 to 255 on one line), metadata held to `app_metadata`'s rules (`Shared\OperatorMetadata`); any person of the tenant a member, of several; deleting either side takes the membership along |
| `Branding` | `Branding`, `TenantBrandingRepository`, `OrganizationBrandingRepository`, `CustomCss`, `CustomCssPolicy`, `ParsedStylesheet`, `StylesheetFeature`, `BrandName`, `PageBackground`, `Logo`, `Contrast`, `BrandingLevel`, `Look`, `EffectiveBranding`, the event `BrandingChanged` | A tenant's look, each value optional and falling back on its own to Clavia's; colours six hex digits, a page background refused unless the pages' ink keeps 4.5:1 on it in its scheme; a logo PNG, JPEG or WebP by its content, never SVG; levels in order (Clavia, the tenant, the application, the organisation), the later winning value by value; an organisation's name is its display name; a tenant's stylesheet holds only the allowlist's at-rules and functions, no escape, no `!important`, and is kept as its parse writes it out |
| `Tenancy` | `Tenant`, `TenantId`, `TenantSlug`, `TenantName`, `TenantIdentity`, `InstanceAddresses`, `TenantHosts`, `TenantRepository`, `KeyUsage`, `KeyReferences`, `TenantKeyReferences`, `TenantKeyReferenceRepository`, `CustomDomain`, `CustomDomainId`, `CustomDomainName`, `CustomDomainStatus`, `CustomDomainRepository`, the events `TenantCreated`, `TenantRenamed`, `TenantDeleted`, `TenantKeysChanged`, `CustomDomainCreated`, `CustomDomainVerified`, `CustomDomainLapsed`, `CustomDomainDeleted` | Only the system tenant has no slug, and its id is fixed; a slug is a DNS label, never reserved, never changed; the system tenant's addresses are the settings', every other's derived from its slug (`auth.{slug}.{root}` its issuer's host and relying party id); a custom domain is a host name outside the root, pending until its `TXT` record holds its challenge, serving while verified, lapsed after seven days without the record, verified for one tenant at a time; a tenant reached at one has the domain as its sign-in host and issuer |

The application mirrors these contexts (`Application\OAuth2`, `Authentication`, `Oidc`,
`Management`, `Connection`, `Audit`…). `Application\Port` holds the technical ports: signing
(`TokenSigner`, `SigningKeyStore`, `SignatureVerifier`), secrets (`PasswordHasher`,
`SecretCipher`), persistence (`TransactionManager`, `SchemaMigrator`), the Redis stores
(`SessionStore`, `LoginStateStore`, `MfaChallengeStore`, `ConsentStateStore`,
`DeviceAuthorizationStore`, `PasswordlessChallengeStore`, `AccountLinkStore`,
`ExternalSignInStore`, `WebAuthnChallengeStore`, `NonceRegistry`, `AttemptCounter`), passkeys
(`PasskeyVerifier`), breached passwords (`BreachedPasswords`), mail (`Mailer`, `MailOutbox`),
identity providers (`IdentityProvider[s]`, `OidcDiscovery`), outbound URLs (`OutboundUrls`), deferred work
(`DeferredTasks`, `BackChannelLogoutDelivery`), events (`DomainEvents`), SAML
(`Saml\SamlServiceProvider`: requests, responses, metadata in and out; nothing wired yet) and the
decision engine (`DecisionEngine`, `AccessCheck`, `DecisionEngineFailed`, `StoreHold`) and DNS (`DnsTxtRecords`) and a provider's keys (`KeyReferenceCheck`) and signed requests (`RequestObjectVerifier`, `ClientKeySets`, `RequestObjectDecrypter`) and client assertions (`ClientAssertionVerifier`, `ClientAssertionReplayCache`) and the encryption keys (`EncryptionKeys`,
`EncryptionKeyStore`).

### Fine-grained authorization

Design in `docs/design/fine-grained-authorization.md` (AuthZEN over OpenFGA, #133), built in slices:
the engine (#135), authorization on an API (#136), the identity feed (#137), relationships for APIs
(#139), AuthZEN evaluation (#138), AuthZEN search (#140), then operators' reads (#242) for the
dashboard.

- **OpenFGA runs beside Clavia**, its own container and PostgreSQL, reached by Clavia alone with a
  preshared key (`CLAVIA_FGA_URL`, `CLAVIA_FGA_API_KEY`; unset, the feature is off and
  `NoDecisionEngine` answers every call as unavailable). The URL is infrastructure: not held to
  `OutboundUrlPolicy`, called through its own bounded client (`FgaHttpClientFactory`,
  `CLAVIA_FGA_TIMEOUT`, 2 s, no redirect). Its caches are off, so every answer is strongly
  consistent and nothing is cached here.
- **The port is `DecisionEngine`**: stores, model versions (`AuthorizationModel`, OpenFGA's JSON,
  kept as the text it came as), atomic writes of at most 100 tuples, check, batch check (any size;
  `OpenFgaDecisionEngine` sends parts of 50), list objects, list users (objects only, never a
  wildcard or a userset), read by subject, read by object, and one page of an object's (`readPage`,
  OpenFGA's continuation token passed through). `Domain\Authorization` holds the notation:
  `ObjectType`, `ObjectRef` (`type:id`, never the wildcard `*`), `Relation`, `SubjectRef` (an object
  or a userset `type:id#relation`), `Tuple` (with an optional `Condition`: a name and its stored
  context, at most 4 KiB, not part of the tuple's identity), and the engine's ULIDs (`StoreId`,
  `AuthorizationModelId`), each held to OpenFGA's rules.
- **Fail closed**: every failure is one `DecisionEngineFailed`, never a decision. `refusal` is
  OpenFGA's error code when it refused the request (a 4xx but 401, 403, 408 and 429), null when it
  could not answer (unreachable, too slow, a rejected key, a 5xx, a malformed answer). Logged by
  operation and reason, never with what was sent or the key.
- **A deleted store still answers in OpenFGA** (its deletion is soft): whoever deletes one forgets
  its id in the same step.
- **Authorization on an API** (#136, §5.1): `PUT /api/v1/resource-servers/{id}/authorization`
  (`update:resource_servers`, `ConfigureAuthorization`) takes the model (OpenFGA's JSON, read as
  text so `{}` stays an object), the clients speaking for the API and `denial_reasons`. In order: a
  system API is `409`; a server naming no engine is `409`; each client must exist and be a first-party
  machine client (`422` at `/clients/i`); the API's store is created the first time
  (`clavia-<rs id>`) and kept; the model is written as a new version only when it differs (compared
  as canonical JSON), OpenFGA's refusal a `422` at `/model` with its code alone; then the settings
  are saved and announced in one transaction (`AuthorizationEnabled`, `AuthorizationModelWritten`,
  `ResourceServerChanged` for the clients or reasons). A store made for a request that then fails is
  deleted again. A client speaking for another API is `409` (`authorization_clients`' key). The model
  is kept in `resource_servers` (configuration, not the graph), so `GET` (`read:resource_servers`)
  reads it without the engine; `404` when none was ever set up. `DELETE` switches it off and keeps
  the store; `?confirm=delete` deletes the store and forgets it in one transaction, the engine called
  last so a failure (`503`) rolls back. Deleting the API deletes its store too, best effort (the id
  is forgotten with it). The engine not answering is `503`, nothing changed.
- **The Authorization API** (`https://management.{domain}/access`, the tenant's `TenantHosts::$authorizationApiAudience`)
  is a second system API, registered by `management-api:register` when `CLAVIA_FGA_URL` is set
  (`RegisterAuthorizationApi`, through `SystemApiRegistration`, the Management API's too), with
  `AuthorizationPermission`'s scopes: `evaluate:access`, `search:access`, `write:relationships`.
  A speaking client is granted on it from the shell (`clients:grant`).
- **The identity feed** (#137, §5.4): Clavia writes memberships and nothing else: of a role
  (`role:<id>#member@user:<id>`) in the store of each API the role holds a permission on (a role given within an
  organisation is not one), of an organisation (`organization:<id>#member@user:<id>`, #514) in the store of each API
  whose model declares the type. `IdentityFeed`, a
  subscriber, queues entries in `fga_outbox` (`IdentityFeedOutbox`) in the transaction of the change
  (`RoleGiven`, `RoleTaken`, `UserRolesReplaced`, `RoleChanged` and `ResourceServerChanged` on
  permissions, `RoleDeleted`, `UserDeleted`, `ClientDeleted`, `AuthorizationEnabled`,
  `AuthorizationModelWritten`; `MemberAdded`, `MemberRemoved` and `OrganizationDeleted` for the stores declaring
  `organization`), for every API with a store, on or off. **An entry names a subject,
  never tuples** (`FeedSubject`: `user:`, `role:`, `client:`, `organization:` or `*` for the whole store, every role's
  and every organisation's members): the events say
  what is, not what was, so `StoreReconciler` reads the store and Clavia when it sends, writes the
  difference (deletions first, 100 at a time) and is idempotent. A person or an application gone
  from Clavia loses every relationship naming them, the API's own included, on every type of the
  model. One entry per API and subject: queuing it again moves its `generation`, and a worker settles
  only the generation it claimed (`FOR UPDATE SKIP LOCKED`, a 30-second claim), so a change made
  while one was sent is sent again. **One process at a time reconciles a store** (`StoreHold`,
  `PostgresStoreHold`: a session advisory lock keyed by the store, never taken inside a transaction, let go with
  the work or the connection): `StoreReconciler` reads the API and Clavia while it holds it, so two entries
  covering one relationship (a person and a role, the whole store) never write back a membership one of them
  just took away; a worker finding the store held puts the entry back (`putBack()`, 5 s, no failure counted), and
  `fga:resync` waits a minute for it. Sent after the response (`DeferredTasks`, 5 s), then by
  `fga:sync` (`SyncIdentityFeed`, every minute, 50 s); a failure waits 5 s, 1 min, 5 min, then 10 min
  at a time, and is never given up. `fga:resync <api>` (`ResyncStore`, by id or identifier)
  reconciles every role and organisation Clavia knows, past the outbox. With `CLAVIA_FGA_URL` unset, entries are still
  queued for the APIs that kept a store (one per subject) and `fga:sync` sends nothing until it is set.
- **The Authorization API** (`/access/v1/*`, #139, §5.3), only while `CLAVIA_FGA_URL` is set, is
  contract-first like the Management API: `docs/openapi/authorization-api.yaml` (`AccessContract`) is
  what `AccessApiMiddleware` checks, in the same order (credentials, a token for the Authorization API
  by `AuthenticateAuthorizationCaller`, the operation's scope, the request), and errors are RFC 9457
  problem documents (bearer refusals RFC 6750). `AuthorizationApiCoverageTest` keeps routes and
  document equal; acceptance answers are checked against it; it is published beside the other two.
  Every request is answered from the API its client speaks for (`SpokenForApi`, authorization on;
  `SpeaksForNoApi` is `403`). `POST /access/v1/relationships` (`write:relationships`,
  `WriteRelationships`) writes and deletes at most 100, all or none: objects of Clavia's types
  (`user`, `client`, `role`, `group`) or of none the model declares are `422` pointing at them, and so
  is a `user` or `client` subject Clavia does not know (a userset is the model's to accept); the
  engine's refusal is `422` with its code alone; `204`. `GET …?object=type:id` (`ReadRelationships`)
  reads one of the API's own objects a page at a time (`page_size` 1–100, `page_token`, the answer's
  `next_page_token` absent on the last). The shape is AuthZEN's: `resource` and `subject` as
  `{type, id}`, a subject's `relation` for a userset, an optional `condition` `{name, context}`. Nothing
  of the relationships is stored, logged or audited by Clavia; the engine not answering is `503`.
- **AuthZEN evaluation** (#138, §5.2): `POST /access/v1/evaluation` and `/evaluations`
  (`evaluate:access`, `EvaluateAccess`), held to AuthZEN 1.0: unknown members ignored, a malformed
  request `400` (as everywhere since #239), `X-Request-ID` sent back. A subject is a `user` or a
  `client` the model declares, a resource of a declared type that can be related to, an action a
  relation of that type (`AuthorizationModel::relates()`), no `context.clavia` (all `400`,
  `EvaluationRefused`). **A subject Clavia does not know, a deactivated account or a deleted client is
  denied before OpenFGA is asked.** Clavia adds `context.clavia.subject` (`SubjectFacts`, once per
  subject per request): a person's `id`, `connection`, `app_metadata` (always an object), `roles` (the
  names of their roles holding a permission on this API only), `mfa_enrolled` and `organizations` (their ids); a
  client's `id`,
  `type`, `first_party`. A model reads them through a condition parameter `clavia` of type `map<any>`.
  A batch: at most 50, defaults merged member by member, answers in order, `execute_all`,
  `deny_on_first_deny` or `permit_on_first_permit` (truncated after the deciding answer); an item that
  cannot be asked is `{decision: false, context: {error: {status, message}}}`; one OpenFGA refuses (a
  condition missing a parameter, `validation_error`, a refusal from `batchCheck()` too) is denied
  alone, `condition_failed`, the batch asked again question by question. Reasons (`no_relation`,
  `subject_inactive`, `unknown_type`, `condition_failed`) only to an API with `denial_reasons`; the
  engine not answering is `503`. `GET /.well-known/authzen-configuration` (`AuthZenMetadataHandler`,
  public, an hour) names `https://management.{domain}`, the five endpoints and `search_max_results`;
  Caddy answers it on
  `management.*` and `404` on `auth.*`.
- **AuthZEN search** (#140, §5.5): `POST /access/v1/search/subject|resource|action` (`search:access`,
  `SearchAccess`), the evaluation's rules (`QuestionRules`). Subjects through `listUsers()` (`user` or
  `client`), deactivated or unknown accounts and deleted clients left out as the page fills; there
  `context.clavia` is an empty map, so a condition guarded with `has(clavia.subject)` does not count and
  an unguarded one makes OpenFGA refuse: no results and `context.error` (fail closed). Resources through
  `listObjects()` with the subject's facts; actions: every relation of the type
  (`AuthorizationModel::relationsOf()`) in one batch, in the model's order. A subject Clavia does not know
  has neither, the engine not asked. Sorted by id, capped at 1,000 (`search_max_results` in the metadata),
  paged statelessly: `page.limit` 1–1,000 (50), `page.next_token` an offset with the search's digest
  (another search's or a changed search's token is `400`), empty on the last page; no `total`.
- **Operators' reads** (#242, §5.6): the dashboard speaks for no API, so the Management API answers for
  it from the store of the API in the path (`AuthorizedApi`: no store `404`, no engine `409`; on or off
  alike): `GET …/authorization/models` (`read:resource_servers`, `ReadModelVersions`,
  `DecisionEngine::readModels()`: newest first, `in_force`, `created_at` from the ULID, the model as the
  engine keeps it, 1–20 a page); `GET …/authorization/relationships?object=` (`read:relationships`,
  `ReadApiRelationships`, the Authorization API's read and refusals); `POST …/authorization/evaluation`
  (`read:relationships`, `TryDecision`, `EvaluateAccess::forOperator()`: every step of an API's
  question, a refusal `422` at the member, the reason on every denial, and always `context.model_id`,
  the version read with the settings that checked and answered it, `OperatorDecision`, #453; its own
  schema, `OperatorAccessDecision`: the Authorization API keeps AuthZEN's shape). Both lists are
  `{items, next_page_token}` (a refused token `400`); nothing is audited; the engine not answering is
  `503`. A page's subjects are named with `ids` on the lists of users, clients and roles (#453).

## Flows

### Authorization code with PKCE

`GET|POST /oauth2/authorize` runs `Application\OAuth2\Authorize\Authorize`, which returns
`CodeIssued`, `RequestRefused`, `LoginRequired` or `ConsentRequired`. It throws `OAuth2Error`
only when the error must not be redirected. The order is fixed:

0. **A pushed request** (RFC 9126): a `request_uri` this server handed out at `/oauth2/par`
   replaces the query with the parameters pushed, the query keeping only `client_id` (which
   must be the pushing client's); anything else in it is ignored. An unknown, expired or
   another client's `request_uri` is thrown, never redirected. **Or a signed request object by
   value** (`request`, RFC 9101 §5.1): read by `ReadRequestObject` as at PAR (a refusal thrown,
   never redirected), its parameters alone replace the query, and it is then held as a pushed
   request, `signed`, for `CLAVIA_PAR_LIFETIME`, so everything after goes by reference.
1. **Settle the client and the redirect URI**, or throw. That error is shown to the person,
   never redirected. Redirect URIs match as exact strings (but for a public client's portless
   loopback URI, which takes any port: RFC 8252 §7.3). A client registered with
   `require_pushed_authorization_requests` is refused (`invalid_request`) anything not pushed.
2. **Refuse repeated parameters** (RFC 6749 §3.1), and any `request_uri` but a pushed request's
   (`request_uri_not_supported`). A client with `require_signed_request_object` is refused, on the
   page, any request but a signed one (by value or pushed); one with
   `require_pushed_authorization_requests` is refused a request object by value (it was not pushed).
3. **Validate everything else**: response type, PKCE (S256), scope, `audience` (the API whose
   permissions the scope may hold; unknown is `invalid_target`), `nonce`, `prompt`, `max_age`.
   Failures are sent *to* the redirect URI with `state` and `iss`. An invalid request never
   reaches the sign-in page.
4. **A third-party application asking for a system API** is refused here, before anyone signs
   in.
5. **Decide once whether the person must be seen**: no session, a session through a connection
   the client does not enable, `prompt=login` or `select_account`, `max_age` exceeded, or a
   session whose person is not the one a usable `login_hint` names (`LoginHint::names()`, any case).
   `prompt=none` then answers `login_required`. Otherwise the request is held behind an opaque
   handle (`LoginStateStore`) and the browser goes to `/auth/login`. A `login_hint` (OIDC Core
   §3.1.2.1, `LoginHint`) is recorded with it and fills the address field of the login and sign-up
   forms, what the person types winning: only an address is kept, at most 254 characters, and a
   value this server cannot use is dropped, never refused. The resumed request goes back without
   it, as without `prompt=login`: whoever signs in is who it goes on as, so it cannot ask twice. A signed-in session that
   falls short of the requirement — `acr_values` (`AuthenticationRequirement`: known levels
   only, any one accepted) with the client's and the API's `MfaPolicy` as a floor
   (`withMinimum()`) — **steps up** (`docs/design/mfa-policies.md` §5.1): `prompt=none` answers
   `interaction_required`; otherwise `AskForStrongerSignIn` decides one step, for this endpoint
   and for device approval, and the request is decided again after it. In order: a person who
   holds a factor that would be enough is sent to `/auth/mfa` with a step-up challenge
   (`BeginStepUp`, the request resumed as it is); asked for more than MFA from a one-factor
   session, a person holding an authenticator app gives its code first, where a passkey is then
   within reach; a person with no second factor, a verified address and a requirement MFA meets
   **enrols on the way** (`BeginEnrolmentOnTheWay`: the request held behind a login state, the
   browser sent to `/auth/mfa/enroll?state=…`), and one asked for a passkey who holds none
   **makes one on the way** (`/auth/passkeys/setup?state=…`, below); anyone else gets
   `unmet_authentication_requirements`.
6. **The organisation, then roles**: a request for an organisation is answered for a member only (`access_denied`); a
   client requiring one and a request naming none send the browser to choose (`OrganizationChoiceRequired`). On an API
   that enforces roles, somebody holding nothing there (within the organisation, if any) gets `access_denied`.
7. **Consent** (`ConsentPolicy`): `prompt=consent` asks; a first-party client is not asked for
   no API, or an API allowing skipping; otherwise a consent on record must cover every scope.
   A request needing consent is held behind a handle, and `/auth/consent` shows the screen.
8. **Issue the code**: bound to the client, redirect URI, challenge, nonce, audience and the
   session's `AuthenticationContext` (`auth_time`, `amr`, `sid`). The client is recorded on the
   session for back-channel logout.

A held request is **resumed, not replayed**: the sign-in page and the consent screen send the
browser back to `/oauth2/authorize` with every parameter (`AuthorizationRequest::resumption()`),
minus a `prompt` value already satisfied, and the endpoint decides again with everything as it
is then.
A handle that names nothing any more (expired, spent, forged) is **refused, never ignored**
(`SignIn\HeldSignInRequest`, #218): the login and sign-up pages show "sign-in expired" instead of a
form, and every first factor (password, passkey, sign-up, passwordless start, external and SAML
start) answers `SignInRequestExpired` before it checks or sends anything. Only a page with no handle
at all signs in to this server's own pages. The store keeps which application a handle was for a day
longer than the request (`LoginStateStore::applicationOf()`, the client id alone); when that client
registered an `initiate_login_uri` (`InitiateLoginUri`, operators only, never dynamic registration,
#219), `AuthPageResponder::expired()` answers a `303` there with `iss` (OIDC Core §4) instead of the
page, and the login page's `form-action` names its origin (`Client::formOrigins()`).

`POST /oauth2/token` runs `Token\IssueToken`, which owns what every grant shares (repeated
parameters, `grant_type`, client authentication, the client's right to the grant) and
dispatches to a `Token\Grant`. `AuthorizationCodeGrant`, inside one transaction:

1. locks the code (`lockForRedemption`, `FOR UPDATE`) and **spends it before checking the
   redirect URI and the verifier**, so a wrong guess burns it;
2. on replay, revokes everything the code minted, including its refresh family;
3. re-checks the audience, and narrows the scope with `UserScope`: the API's current
   permissions, cut to the application's user grant when the API is `granted` (read `FOR SHARE`
   through `DelegatedAccess`), then to the person's roles when the API enforces them;
4. issues the access token, the refresh token (when the client holds the grant) and, for an
   OpenID Connect request, the ID token, signed inside the same transaction, so a signing
   failure leaves the code unspent.

A refusal that must survive (a replay) is returned from the transaction and thrown after
commit, because throwing inside would roll the spend back.

### Pushed authorization requests

`POST /oauth2/par` (RFC 9126, `Par\PushAuthorizationRequest`) takes an authorization request
over the back channel: the client authenticates as at the token endpoint (a public one names
itself), the request is held to the authorization endpoint's rules (`AuthorizationRequestRules`,
shared by both), and a `request_uri` (`urn:ietf:params:oauth:request_uri:…`) comes back, `201`,
good for `CLAVIA_PAR_LIFETIME` (60 s by default). A `request_uri` in the push is refused, and
`client_secret` is never stored. The pushed request lives in Redis
(`PushedAuthorizationRequestStore`): read as often as the browser comes back, spent when it
yields a code, and pushed again under a new handle — as long as the login state — when it is held
for the sign-in page, consent or a step-up. Discovery names the endpoint;
`require_pushed_authorization_requests` is per client (RFC 9126 §6), off by default.

**Signed requests** (RFC 9101, RFC 9126 §3; `docs/design/signed-authorization-requests.md`): a push may
be one JWT, `request`, signed with a key the client registered (`jwks`, `ClientJwks`) or publishes
(`jwks_uri`: `ClientKeySets`, `HttpClientKeySets` on `RedisClientKeyCache`; fetched through `OutboundUrlPolicy`,
64 KiB, the set held to `ClientJwks`'s rules, fresh an hour, read again for a `kid` it lacks at most once per
minute window per URL on the server's clock, the last good set kept a week). `ReadRequestObject` is the one door: the outer `client_id` names the client; `RequestObjectVerifier`
(`JoseRequestObjectVerifier`) checks `typ` (`oauth-authz-req+jwt` or none), an `alg` the client allows
(`request_object_signing_alg`, or ES256, Ed25519, EdDSA, RS256; never `none`, a MAC or PS256), the key by
`kid` or the only one that suits (never tried in turn), the signature, then a payload naming no member
twice; `RequestObjectClaims::check()` the claims. The object's parameters alone are the request (RFC 9101
§6.3), and the pushed request is `signed`, kept when it is pushed again. Every refusal is one
`invalid_request_object` (the reason logged). **An encrypted object** (a JWE, RFC 9101 §6.1,
docs/design/encrypted-request-objects.md §5.2, #397) is opened first, by the same door: once the client is known,
an address past `RequestObjectThrottle` (a counter of its own, never the sign-in's, which a page making its visitors
send forged objects by value would otherwise lock out; as strict as `CLAVIA_LOGIN_MAX_ATTEMPTS`) is refused it unread
(`throttled`);
otherwise `RequestObjectDecrypter` (`JoseRequestObjectDecrypter`: `alg` `RSA-OAEP-256`; `enc` `A256GCM`,
`A128GCM`, `A256CBC-HS512` or `A128CBC-HS256`, web-token's content encryption; the `kid` of an encryption key
that still decrypts, a retired one within its grace included; no `zip`, no `crit`, no member twice) checks the
header before the one key operation (`EncryptionKeys::decryptKey()`), carries on with a random content key when it
does not unwrap (RFC 7516 §11.5), and the payload must be a compact JWS (`unsigned`); a failure is `decryption`.
Every refusal once a JWE is opened counts against the address, the signed object's own included (anybody can encrypt
a badly signed object to the public key). What it holds is then read as a signed object: encryption never stands in for a
signature, so a client required to sign may send it encrypted. A client that declared what it encrypts with
(`request_object_encryption_alg`, `_enc`, Management API and dynamic registration, #398) is held to it: the decrypter
is handed its pins (`RequestObjectEncryption::algorithms()`, `encryptions()`), the default `enc` applied when read,
never stored. The authorization endpoint
reads an object by value through the same door (step 0 above). A client with
`require_signed_request_object` (RFC 9101 §10.5, needs keys) is refused anything unsigned at PAR
(`invalid_request`, RFC 9126 §2.3) and at the authorization endpoint (on the page). Discovery names
`request_parameter_supported: true`, `request_object_signing_alg_values_supported`,
`request_object_encryption_alg_values_supported`, `request_object_encryption_enc_values_supported` and
`require_signed_request_object: false`. `seed-dev` makes the encryption keys, as it makes a signing key.

### DPoP

A request to the token endpoint may carry a DPoP proof (RFC 9449, design in `docs/design/dpop.md`):
a JWT in the `DPoP` header, signed by a key the client holds. `ReadDpopProof` is the one door:
exactly one header; the cryptography in `JoseDpopProofVerifier` (`typ: dpop+jwt`; ES256, Ed25519,
EdDSA or RS256 with a key of the matching type, both Edwards names an Ed25519 key, `EdDSA` deprecated
by RFC 9864 and verified by the verify-only `PolymorphicEdDsa` until 1.0.0 (`dpop.md` §12), a key's
own `alg` the header's; no private member; never PS256, whose pure-PHP verification costs a second;
each proof accepted counted by algorithm, `clavia_dpop_proofs_total`); the request in `ProofRequirement` (`htm`; `htu` against this
server's own URL, normalised, never the `Host`; `iat` within `CLAVIA_DPOP_PROOF_LIFETIME` and
5 s ahead; `ath` and the bound key where a token is presented); the server's nonce
(`DpopNonces`, one per `CLAVIA_DPOP_NONCE_LIFETIME`, the previous one accepted; `use_dpop_nonce`
with `DPoP-Nonce`); then the `jti`, claimed once per key (`DpopReplayCache`). The proof is read
before the grant runs, so a bad one spends no code. What the grant issues is bound to the key:
`token_type: DPoP`, `dpop_jkt` on the access token, `cnf.jkt` in JWT access tokens and
introspection. The answer carries the next `DPoP-Nonce`. A refusal is one
`invalid_dpop_proof`; the reason is logged. Without a proof a token is a bearer token, unless
the client is registered with `dpop_bound_access_tokens` (RFC 9449 §5.2, off by default, in the
Management API): then a token request without a proof is `invalid_dpop_proof`, refused before the
grant runs, so a code is not spent.

Codes and refresh tokens are bound too. `dpop_jkt` at `/oauth2/authorize` (validated with the
other parameters) binds the code; a `DPoP` header at `/oauth2/par` binds the pushed request to the
proof's key, and a `dpop_jkt` naming another is `invalid_dpop_proof`. A bound code redeemed without
a proof from its key is `invalid_grant`, and spent. A **public** client's refresh family is bound to
the key it started with; a refresh without it is `invalid_grant` and spends nothing. A
confidential client's family is not bound (RFC 9449 §5): its authentication binds it.

This server's own protected resources, userinfo and the Management API, check the binding
(`CheckSenderConstraint`, RFC 9449 §7): a bound token comes as `Authorization: DPoP` with a fresh
proof for the method and the URL this server knows (never the `Host`), naming the token (`ath`)
and signed by its key; no server nonce is asked there, the proof's age and the `jti` bound replay.
A bound token sent as `Bearer` is `invalid_token`, so binding is not optional for a thief; a
bearer token sent as `DPoP` is `invalid_token` too. A bad proof is `invalid_dpop_proof`, and a
DPoP request is challenged with `WWW-Authenticate: DPoP` and the `algs` accepted.

### Client authentication

One method per request, read from what the request carries: a body `client_assertion` (or
`client_assertion_type`) is `private_key_jwt`, an `Authorization` header is Basic, a body `client_secret` is
`client_secret_post`, a bare `client_id` is `none`. Methods are never tried in turn, and mixing them is refused.
The method must equal the client's registered `token_endpoint_auth_method`, so the right secret through the wrong
door fails. Every failure is the same `invalid_client` (401 with `WWW-Authenticate` at the token endpoint); its
reason, when there is one, goes to the log alone (`OAuth2Error::$reason`, logged by `OAuth2Responder::tokenError()`
with the endpoint's name).

**A key instead of a secret** (#509, `docs/design/multi-tenancy-organisations.md` §5.6; OIDC Core §9, RFC 7523 §2.2
and §3): a confidential client registered with `private_key_jwt` and keys (`jwks` or `jwks_uri`) is given no secret
(a secret kept from before proves nothing; moving back to a secret method needs one, rotated first), and proves
itself with a JWT it signs, at every endpoint that authenticates a client. `ReadClientAssertion` is the one door:
the client the assertion's `iss` names, registered with this method before any signature is checked; the signature
(`ClientAssertionVerifier`, `JoseClientAssertionVerifier`, read as a request object is by `SignedClientJwt`: `typ`
`client-authentication+jwt` or none, an `alg` the key suits, the key by `kid`, never tried in turn; a `jwks_uri`
read again for an unknown `kid`); the claims (`ClientAssertionClaims`: no authorization request parameter, `client_id` above all, so a signed request
object a browser saw never passes for the client's credential; `iss` and `sub` the client, `aud` **one
string**, the issuer or the token endpoint's URL, and at PAR its own URL too (RFC 9126 §2), never a list; `exp` within
`CLAVIA_CLIENT_ASSERTION_LIFETIME` of now and of `iat`; a short `jti`); then the `jti` spent once per client
(`ClientAssertionReplayCache`, Redis, the tenant's). The audience was the issuer alone in the design
(`draft-ietf-oauth-rfc7523bis`); the maintainer widened it to the endpoint URLs for interoperability (the OpenID
conformance suite and most libraries send the token endpoint's). Self-registration takes it under the protected
policy only, with keys. Migration `0072` lets a confidential client hold no secret when it authenticates by key.

**Failures are limited** (`ClientFailureThrottle`) at the four endpoints that authenticate a
client: token, introspection, revocation, device authorization. Only failures count, so a busy,
well-behaved client is never refused. Every `invalid_client` counts against the client address
(`REMOTE_ADDR`); a grant refused as `invalid_grant` counts against the address and, when the
client proved itself with a secret, against the client. A client id alone is never a subject:
it is not secret (a public client's is in every authorization URL), and counting failures under it
would let anyone lock that client out. Past `CLAVIA_TOKEN_MAX_FAILURES` within
`CLAVIA_TOKEN_FAILURE_WINDOW` (every failure restarts it) the endpoint answers `429` with
`Retry-After` and `temporarily_unavailable`, before any secret is checked, which also bounds
the PBKDF2 work an address can cause. `authorization_pending` and `slow_down` are not failures.

### Sign-in

All first factors end at `SignIn\CompleteFirstFactor`, which either establishes the session or,
when a factor is confirmed, opens the second-factor challenge. A second factor therefore
applies however the person signed in.

- **The login page** (#409) has one address field for every way in: the password form's, whose code and
  link buttons submit it to `/auth/passwordless/start` (`formaction`, so no script; that handler reads the
  address, `mode`, `state` and the CSRF token, never the `password` that comes along), and the passkey's
  autofill (`username webauthn`). Without a password the emailed code is the form's own, and its primary
  button; below the "or", the passkey, the emailed sign-in and the other providers, all secondary.
- **Password** (`SignInWithPassword`): looks only in the pools the application enables. An
  unknown account, wrong password, deactivated account, missing password and throttled subject
  are one outcome (`CredentialsRejected`), one message, one status. `simulateVerification()`
  spends the same time when no hash is checked. Throttling counts per account and per client
  address (`REMOTE_ADDR` only). A sign-in that writes to the account (a password hashed again at
  today's cost, an address verified by an emailed code, an account linked by its address) writes
  from the account as it is then, its row locked (`UserRepository::lockForChange()`) and checked
  again, never from the copy read first: a deactivation, a reset or a change of address made
  meanwhile is never saved over. So do the account's own changes (`ResetPassword`, `ConfirmEmail`,
  `RemovePassword`): a link is checked again against the locked account (`AccountLink::stillMatches()`).
- **Passkey** (`BeginPasskeySignIn`, `SignInWithPasskey`, design in `docs/design/passkeys.md`
  §6.2): the login page offers one in the address field's autofill and behind a button, wherever
  the application lets anybody in. No address is typed: the passkey names its owner by the user
  handle. The ceremony is bound to the page's login state (or, on a page reached directly, to its
  own handle), user verification is required, and the throttle counts per client address, since
  there is no account to count against first. The account must be active and its connection one
  the application allows. Every refusal is `CredentialsRejected`, a wrong password's answer. With
  `CLAVIA_PASSKEY_SATISFIES_MFA` (on by default) a verified passkey is multi-factor by itself
  (`amr` `hwk` or `swk`, then `mfa`); off, the second factor follows, and it cannot be a passkey
  (`MfaChallenge::firstFactorWasAPasskey()`): one device would count twice. An authenticator app
  or a recovery code finishes it. An account is never left with no way in (`Account\WaysIn`, #471:
  a password in a pool, a passkey while passkeys are on, or a linked identity; an `email` account
  always has its address): removing a passkey, removing the password and an operator's unlinking of
  an identity each ask it of the account they hold locked, so two at once are counted one after the
  other.
- **Second factor** (`CompleteSecondFactor`, `CompletePasskeySecondFactor`): asked of an account
  with a confirmed authenticator app or a passkey. The challenge asks for the factor the person
  carries; a **recovery code is a recovery procedure, not a second way in** (#299), so it is reached
  on purpose at `/auth/mfa?recovery=1` — the same challenge with the recovery-code field, offered by
  a link, and the screen itself only where nothing else can answer. The page (#411) puts the passkey
  first and the app's six-digit code after "or use your authenticator app" (said only once the module
  shows the passkey's button; without it, the code's Continue is the primary button); the recovery
  screen is a page of its own ("Use a recovery code"), with the way back naming what the account holds
  and a notice to ask the operators when no code is left. The POST and the use case are
  the same either way. The challenge lives in Redis behind the
  `clavia_mfa` cookie (`Path=/auth`). A TOTP code (RFC 6238: SHA-1, six digits, thirty seconds,
  one step either side) is checked with the factor row locked, and its step is recorded; a
  recovery code, which answers for either kind of factor, is spent by one conditional `UPDATE`.
  A passkey answers a ceremony the page opens each time it renders, bound to the challenge
  (`POST /auth/mfa/passkey`); presence is enough, its counter must grow, and its use is a
  conditional write. Guesses of every kind are bounded per challenge (`CLAVIA_MFA_MAX_ATTEMPTS`)
  and by the sign-in throttle. Seeds are sealed with `SecretCipher` (`user:<id>:totp` as
  associated data), never hashed. `amr` gains `otp`, or `hwk`/`swk` (and `user` when nobody was
  verified), then `mfa`. Turning the app off keeps the recovery codes while a passkey remains; an
  operator's reset takes them.
- **SAML connections** (`docs/design/saml-connections.md`, built in slices).
  `POST /api/v1/connections` with `strategy: saml` and a `saml` object reads the identity provider
  from `saml.metadata` (the document) or `saml.metadata_url` (fetched now, `SamlMetadataSource`
  through `OutboundUrlPolicy`, 1 MiB): `SamlConfiguration` holds it to `SamlServiceProvider::readMetadata()`
  (one `EntityDescriptor`, or an aggregate of exactly one as Keycloak sends; one SAML 2.0
  `IDPSSODescriptor`; an https HTTP-Redirect sign-on service; 1 to 3 RSA ≥ 2048 signing
  certificates), and each refusal is a `422` pointing at its field (`SamlMetadataRefused`).
  `POST …/{name}/refresh-metadata` reads the URL again (`409` for another kind or a document). The
  answer shows the certificates by SHA-256 and stated expiry (never enforced: keys are pinned), the
  options, and the service provider's entity ID, ACS and metadata URLs (`SamlServiceProviderEndpoints`:
  `https://auth.{domain}/auth/saml/{connection}`), with a warning when there are no keys.
  `GET /auth/saml/{connection}/metadata` (`DescribeSamlServiceProvider`) is this server's
  `EntityDescriptor` with the current and next certificates of each usage and the encryption methods,
  valid against the SAML metadata schema, public for an hour (Caddy's `no-store` excepts it); `404`
  for anything but an enabled SAML connection.
- **SAML sign-in** (`External\Saml\*`, design §5.3): the login page's button goes to `GET
  /auth/saml/{connection}` (`BeginSamlSignIn`): a pending sign-in carrying the `AuthnRequest`'s id,
  its handle the `RelayState` and the `clavia_external_state` cookie, the browser sent out by
  HTTP-Redirect, the request signed (Bindings §3.4.4.1: `SigAlg` RSA-SHA256 over the query as sent,
  through `ServiceProviderKeys::sign()`) whenever the connection's `sign_requests` is on and a
  current signing key exists. The identity provider POSTs to `…/acs` (`ReceiveSamlResponse`),
  a cross-site POST that carries no `Lax` cookie, so the response is only parked under a one-time
  handle (`SamlResponseStore`, 60 s) and the browser sent on with a `303` to `…/complete?h=…`
  (`CompleteSamlSignIn`), where the cookies come back: the parked response claimed; its `RelayState`
  equal to the cookie (constant time); the pending sign-in claimed for this connection; the
  application still allowing it; `SamlServiceProvider::consume()` with the connection's certificates
  and this request's id; the assertion id claimed until it expires (`SamlAssertionReplayCache`). An
  `EncryptedAssertion` is decrypted first: the content key unwrapped through `decryptKey()` (a
  `ContentKeyDecrypter` the use case hands the port: the key the `EncryptedKey`'s certificate names,
  or each encryption key, next, current and retired), RSA-OAEP only (`rsa-oaep-mgf1p`, or 1.1's
  `rsa-oaep` with SHA-1 or SHA-256 and MGF1 to match), never `rsa-1_5`; then AES-GCM, or AES-CBC
  only when the connection turns `require_gcm` off (it is on by default: accepting CBC would expose GCM
  ciphertexts too, the algorithm an assertion names being unauthenticated); `require_encryption`
  refuses a plain assertion. The
  plaintext is held to a plain response's rules, and its signature checked after. Every failure is
  the same page after the same steps, the handles spent first. A refusal of the response itself
  (`consume()`, a replay) counts against the client address in the sign-in throttle (`LoginThrottle`,
  which refuses before anything is read once it is reached); an earlier one (expired, another browser)
  does not, since a forged cross-site POST could otherwise lock its victim out. The
  person is `(connection, subject)` (`ResolveExternalAccount`); the address comes from the attribute
  the operator named or an address `NameID`, verified only when the connection trusts the identity
  provider. An untrusted address still makes an account for a new subject, unverified and linked to
  nothing (`User::registerFromAssertion()`); no address at all signs nobody in. Then
  `CompleteFirstFactor` (`amr` `ext`), so a second factor applies. Every refusal is the external
  sign-in's one page and one `SignInRefused`; the handler logs the category (`signature`,
  `audience`, `replayed`…), never what the identity provider sent.
- **External** (`BeginExternalSignIn`, `CompleteExternalSignIn`): Google, GitHub, or an
  operator-registered OpenID Connect provider. Clavia holds itself to its own rules: an opaque
  `state` in the redirect and in the `clavia_external_state` cookie, compared in constant time
  and claimed with `GETDEL`; PKCE S256; a nonce; the code exchanged server-side. An identity
  is `(connection, subject)`, never an address. `ResolveExternalAccount` links a known subject;
  links a verified address matching exactly one account when `CLAVIA_SOCIAL_AUTO_LINK` allows;
  otherwise creates a verified, password-less account. A provider's words never reach the page.
  `amr` is `ext`.
- **Passwordless** (`Passwordless\*`): the built-in `email` connection. A six-digit code
  answers the browser whose `clavia_passwordless` cookie names the challenge, within
  `CLAVIA_PASSWORDLESS_MAX_ATTEMPTS`. The code page offers a link instead (#410): a second form posting
  the same address and the challenge's login handle to `/auth/passwordless/start`, so nothing is typed
  again and the request goes on. A link answers whoever opens it, and only on a POST, so a
  mail scanner's GET spends nothing; its page names the application only when somebody vetted it
  (`PasswordlessPrompt::$application`). Sends are limited per address and client address. Mail is
  sent synchronously; a failure is a 503, and the `none` backend makes the connection
  unusable. `amr` is `otp`.
- **Self-service accounts** (`Account\*`, design in `docs/design/self-service-accounts.md`).
  A pool may take sign-ups (`allow_sign_up`) and may require a verified address
  (`require_verified_email`), both off by default. `ConnectionAccess::signUpPool()` picks the
  pool: the default one when it is open, otherwise the first by name. `SignUp` creates the
  account unverified (`UserSignedUp`) and mails a verification link. In a pool requiring a
  verified address the answer is "check your inbox" whatever happened, and a taken address is
  mailed a notice instead; a pool that does not signs the new account in at once and says when an
  address is taken. Password sign-in refuses an unverified account in such a pool *after* its
  password verifies (`EmailVerificationRequired`) and sends a new link. `RequestPasswordReset`
  always answers the same and mails only existing accounts; `ResetPassword` screens the password
  before spending the link, changes the password, marks the address verified, and ends every
  session (`SessionEndReason::PasswordReset`). Links are `AccountLink`s in Redis (digest keys,
  `GETDEL`), spent only by a POST, and dead once the address changes or, for a reset, once the
  password does (a fingerprint of the hash). Account mail has its own `EmailSendLimit`
  namespace. Confirming an address never signs anyone in. An operator can mail the same link
  to an account (`POST /api/v1/users/{id}/password-reset`, `create:user_tickets`,
  `Management\Users\SendPasswordLink`): an invitation when the account has no password
  (`POST /api/v1/users` takes none: the account cannot sign in with a password until it
  chooses one), a reset when it has one, refused for a deactivated account or one outside a pool. The caller is
  authenticated, so unlike the public form it is told how it went: `202`, `429` when the send
  limit is reached, `503` when no mail can be sent.

- **Choosing a password** (`Account\PasswordScreen`): at sign-up, at a reset and through the
  Management API, `PasswordPolicy` first, then, with `CLAVIA_BREACHED_PASSWORD_CHECK` on (off by
  default), Have I Been Pwned's Pwned Passwords by k-anonymity (`PwnedPasswordsRange`: five
  characters of the SHA-1 leave, with `Add-Padding`, through `OutboundUrlPolicy`). A breached
  password is refused like one the policy refuses. An unreachable service lets the password
  through and logs a warning: NIST SP 800-63B §5.1.1.2 asks for the check, and somebody else's
  outage must not lock people out. At sign-up it runs after the limit per client address, which
  bounds how often a client can make this server ask. The sign-up and reset pages say breached passwords are refused
  only while the check is on (`account.password_hint_breached`; `SignUpHandler` and `PasswordResetHandler` given
  the setting by their factories). Operators read whether it is on at `GET /api/v1/password-screening`
  (`read:connections`, `ReadPasswordScreening`, #431: `{"breached_password_check": bool}`, the setting handed to the
  use case by its factory, never read by it).

- **MFA policies** (`MfaPolicy`, `optional`, `required` or `phishing_resistant`, on `Client` and
  `ResourceServer`, `mfa_policy` in the Management API): `required` is the MFA level and
  `phishing_resistant` the `phr` level (`docs/design/passkey-policies.md`, built in slices), the
  stronger of the application's and the API's a floor at the authorization endpoint and at
  device approval (`DecideDeviceRequest`, which steps up or sends to enrol and back to the same
  code). Under `phishing_resistant` a passkey holder steps up, a recovery code never answers,
  somebody without a passkey makes one on the way (below), and anybody else is
  `unmet_authentication_requirements`. `Management\MfaPolicies` is the one place
  the four operations read the value: with passkeys off, `phishing_resistant` is
  `PolicyCannotBeMet`, `422` at `/mfa_policy`; turned off afterwards, the endpoint fails closed.
  New authorizations only: refresh tokens issued before keep working. **Enrolment on the way**
  (`mfa-policies.md` §5.3): the enrolment pages carry the held request's `state`
  (`DescribeEnrolmentOnTheWay`); confirming an authenticator app raises the session
  (`FinishEnrolmentOnTheWay`: `otp`, `mfa`) and mails the owner a notice, outside the send
  limit; making a passkey goes back to the request, whose step-up then asks for it. The
  recovery codes lead back with `POST /auth/mfa/enroll/continue`. Trust on first use: only a
  verified address may enrol on the way.

- **A passkey on the way** (`docs/design/passkey-policies.md` §5.2, §5.3): a request not met by
  MFA sends somebody who holds no passkey to `GET /auth/passkeys/setup?state=…`
  (`LoginState::$passkeySetup`, `PasskeySetup::Required`: the page's wording is the held
  request's, never the URL's), whose one button is `POST /auth/passkeys/new` with the `state`.
  `BeginEnrolmentOnTheWay` allows it with passkeys on, under `CLAVIA_PASSKEY_MAX_PER_USER`, from
  a session at the MFA level, or from an account with no second factor and a verified address
  (trust on first use); a one-factor session of an account holding a factor gives that factor
  first, so it is never easier than the account pages. The new passkey proves nothing until it
  signs (attestation is `none`): the request, decided again, asks for it. A passkey made with a
  held request, MFA's enrolment on the way included, mails the owner a notice of its own
  (`EnrolmentNotice`, `mail.passkey_added`; a verified address only, after the commit, outside
  the send limit). A sign-in too old to make a passkey is made again and comes back to the page
  that held the request, through the application's connections. **A lost passkey**: the step-up
  page of a session at the MFA level, where only a passkey can answer, offers
  `POST /auth/mfa/passkey/new` (`ReplaceLostPasskey`: the browser's own session, the step-up
  closed, the setup opened though the account lists passkeys); never to a one-factor session,
  and an account at its limit goes to `/auth/passkeys` to remove one.

- **A passkey offered** (`docs/design/passkey-policies.md` §5.4): a pool or the `email` connection
  with `offer_passkeys` (Management API; refused, `422` at `/offer_passkeys`, on any other kind,
  and by the database) offers a passkey after a sign-in without one. `Passkey\OfferPasskey` is
  asked by the authorization endpoint after roles and before consent, never with `prompt=none`
  and never at device approval (`isDue()`, then `hold()`, so a pushed request is re-pushed only
  when offered): the session through the account's own connection, recent, without a passkey,
  the account holding none, and not offered within `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS` (30),
  counted per account when decided (`AttemptCounter`, `passkey-offer:`). The held request
  (`PasskeySetup::Offered`) shows `/auth/passkeys/setup` with **Create a passkey**, revealed by
  `passkeys.js` only where a passkey can be made, and **Not now** (`POST /auth/mfa/enroll/continue`,
  the request untouched), which reads **Continue** without it; beneath, revealed with the offer, when it
  is made again (the interval, `PasskeysHandler` given it by its factory). A required passkey wins: it is
  decided at step 5. An accepted offer mails no notice: it is the account page's passkey.

- **Passkeys only** (`docs/design/passkey-policies.md` §5.5): `/auth/passkeys` offers a pool
  account with a password and a passkey (and its authenticator app, with
  `CLAVIA_PASSKEY_SATISFIES_MFA` off: `Account\PasswordRemovalRule`) to remove the password,
  `POST /auth/password/remove` (`Account\RemovePassword`). Only a session that signed in with a
  passkey and without the password, within `CLAVIA_PASSKEY_REAUTH_WINDOW`; anything else signs in
  again. `User::removePassword()` and `PasswordRemoved` (`user.password_removed`, by the person)
  in one transaction; other sessions stay, a reset link mailed before dies with the password, and
  a new one gives a password back. Never an operator, never a link.

- **Passkeys** (`Passkey\*`, design in `docs/design/passkeys.md`; phase 1, a second factor). The account page `/auth/passkeys` lists them; `POST /auth/passkeys/new` opens a
  registration ceremony (`BeginPasskeyRegistration`) and shows the page that runs `passkeys.js`,
  whose form posts the browser's `toJSON()` to `POST /auth/passkeys`
  (`CompletePasskeyRegistration`): claimed, verified (`PasskeyVerifier`), saved and announced in one
  transaction. The first passkey of an account with no authenticator app and no recovery codes
  brings a set, shown once ("Save your recovery codes", the two-factor page's, `partial::recovery-codes`:
  Copy all, Download as a file, and a box the browser requires ticked, which is never sent). Rename and
  remove are `POST /auth/passkeys/{id}/name|remove` (rename behind a `<details>`, so no script; remove
  one POST, with no confirmation, so its button promises none). The two-factor settings are two cards,
  passkeys and the authenticator app, each with its state, then the recovery codes left. With
  `CLAVIA_PASSKEYS_ENABLED=false`, or an issuer that is not https, the routes do not exist.
  Operators list a user's passkeys (`GET /api/v1/users/{id}/passkeys`, never a credential id or
  key) and remove them one by one (`DELETE …/passkeys/{passkey_id}`); a user's `mfa_enrolled`
  counts passkeys, and `passkey_count` says how many.

**Sessions** have one door per operation. `Sessions::establish()` is the only way a browser
becomes authenticated, and it always rotates the identifier. `resolve()` is the only way to read
one: it slides the idle window up to the absolute ceiling. `end()` is the only way to stop one.
`stepUp()` is the only way one gains a factor: only the browser's own session, named by the
`sid` the step-up challenge holds; `amr` gains the factor and `mfa`, `auth_time` becomes now, the
identifier rotates, and the `sid`, the clients signed in through it and the absolute expiry stay.
A step-up challenge (`MfaChallenge::stepUp()`) is answered only by a factor that makes the
session meet the request (`isAnsweredBy()`, `SecondFactors`): an app's code or a recovery code
never answers a request for `phr`.
The session identifier is stored as its digest; the `sid` is a second, unrelated token.
`ResolveEndUser` answers "who is this?" for every browser-facing handler, and re-checks that the
account is still active.

### Refresh tokens

A family starts at code redemption (or device approval). **Every refresh spends the token**
under the row lock and issues a new pair; there is no reuse grace. A spent token presented again
is a replay: the family and every access token it minted are revoked (RFC 6749 §10.4). Only a
successful refresh spends: a wider scope, another client, an expired or revoked token, a
deactivated account or roles taken away all leave it untouched, and every bad token is the same
`invalid_grant`. The refresh token carries the ceiling of what was authorized; `UserScope`
recomputes the access token's scope at every refresh. A family has an idle lifetime per token
(`CLAVIA_REFRESH_TOKEN_LIFETIME`) and an absolute deadline fixed at sign-in
(`CLAVIA_REFRESH_TOKEN_ABSOLUTE_LIFETIME`). A refresh issues no ID token, and ignores `audience`.

### Client credentials

A machine token always names its API: `audience` is required. `openid` is refused first; then a
scope beyond the client's `ClientGrant` is refused, never narrowed; and an omitted scope is the
whole grant. `grantableOn()` intersects the grant with the API's permissions now, so withdrawing
a permission takes effect on the next token. The token has no subject, so every surface that
describes a person (userinfo) refuses it; introspection's `sub` names the client acting as
itself, as its JWT does (RFC 9068 §2.2), so a resource server tells it from a person by `sub`
alone. Client grants (`docs/design/client-grants.md`) are read on the Management API
(`read:client_grants`), a client's and an API's, and written there (`update:client_grants`) **by a
person only**: a machine's own token writes none whatever its scopes (`PersonRequired`, 403), or it
could widen its own access. **A system API is granted from the shell only** (`clients:grant`; 409
over HTTP). Narrowing or removing a grant revokes the client's own live tokens on that API, the
shell's included; a JWT stays good where a resource server checks it alone. Issuance reads the
grant `FOR SHARE` (`lockForIssuance()`) until its token is stored, so no token slips past a
narrowing. A third-party client never gets a token for a system
API.

### User grants

Design in `docs/design/user-grants.md`. A `ClientGrant` has a `SubjectType`: `Client` (the above) or
`User`, the most an application's tokens may carry when it acts for a person. Every
`ClientGrantRepository` method names the subject type, and nothing reads both: a user grant never
lets a machine in, nor a client grant an application act for anyone. An API's `UserAccess` is `all`
(default; user grants kept, never read) or `granted`: `ResourceServer::delegationCeiling()` gives
no cap, the grant's `grantableOn()`, or a refusal without one. `DelegatedAccess` asks it, from
`ReadRequestedAccess` (authorize, PAR, device code: `access_denied` before sign-in, `invalid_scope`
beyond the grant, OIDC scopes never capped) and from `UserScope` (code, device code, refresh:
`invalid_grant`, or narrowed; the grant read `FOR SHARE` inside the minting transaction, which the
device grant now has too). Written as client grants are (a person only, never a system API over
HTTP; `/user-grants` paths, `GrantSubject` picks the kind from the operation), for a client with the
code or device grant, and for an unvetted one only on an API that accepts it. Narrowing or removing
one on a `granted` API revokes the client's live tokens held for people there
(`revokeHeldForPeople`); switching an API to `granted` (`UpdateResourceServer`, `409` on a system
API; `apis:user-access` from the shell) revokes, in its transaction, those of every client without a
user grant and those wider than a granted client's grant (`WithdrawUngrantedTokens`). Refresh tokens
are kept: the next refresh narrows or refuses.

### Dynamic client registration

Design in `docs/design/dynamic-client-registration.md` (RFC 7591, RFC 7592), built in slices.
`CLAVIA_CLIENT_REGISTRATION` is `off` by default, or `token`: registration is only ever open to a
bearer of an **initial access token** an operator issued (`POST /api/v1/initial-access-tokens`,
`create:initial_access_tokens`, or `clients:registration-token`), never to anybody at all. A token
is its own kind, not a Management API token: a 43-character secret shown once and stored as its
digest, with a description, an expiry (a minute to ninety days, seven by default), a number of
uses (1 to 1000) and a revocation (`DELETE …/{id}`; the clients it registered keep working). Its
uses are spent by one conditional `UPDATE` (`InitialAccessTokenRepository::spendOne()`), never
written by `save()`, so two registrations cannot share the last. Its state (`active`, `expired`,
`used_up`, `revoked`) is worked out, never stored; `GET …?state=` (#431) filters by it with the
domain's rule written in SQL (`PhpDbInitialAccessTokenRepository::STATE`, the `CASE` of `stateAt()`,
revoked then expired then used up), the double by `stateAt()` itself, and the contract holds them to
agree at every instant, the expiry's included. `GET /api/v1/client-registration`
(`read:initial_access_tokens`, `ReadRegistrationPolicy`) answers the `mode` and the three unused
lifetimes in days: configuration, handed to the use case by its factory as a `RegistrationPolicy`
(`RegistrationMode` mirrors `Configuration\ClientRegistration`), never read by it.

`POST /oauth2/register` (RFC 7591 §3, `RegisterClientDynamically`) exists only when registration
is on, and discovery names it (`registration_endpoint`) only then. In order: the client address
is counted (`CLAVIA_CLIENT_REGISTRATION_MAX_PER_ADDRESS` per `CLAVIA_CLIENT_REGISTRATION_WINDOW`,
valid or not; `429` past it); the initial access token (`Authorization: Bearer` only) is looked up
and spends nothing yet: missing is a bare challenge, anything else unusable one `401
invalid_token`; the JSON object is read by `RegistrationMetadata`, the one place the policy lives
(`400` with `invalid_redirect_uri`, `invalid_client_metadata` or `invalid_software_statement`,
the field named, never its value); then one transaction spends a use, registers the client and
its `ClientRegistration` (the digest of its registration access token, for RFC 7592), and
dispatches `ClientRegistered` with the client as the actor and the token as `registered_with`.
It may register the keys it signs its requests with (`jwks`, `request_object_signing_alg`,
`require_signed_request_object`, the Management API's rules) under either policy, and a `jwks_uri` under
the protected one only.
**A self-registered client is third-party by construction** (`tpc_…`, generated from nothing in
the request), so it never reaches a system API. It holds `authorization_code` and
`refresh_token` only (no machine client, no device flow), authenticates with `none`,
`client_secret_basic` (the default) or `client_secret_post`, keeps PKCE, has no connections of
its own, and may set `dpop_bound_access_tokens` and its keys; everything else of the operator's
(`mfa_policy`, PAR, `require_pkce`) and every unknown member is ignored and left out of the
answer. Redirect and post-logout URIs are https without a fragment, or, for a public client, http
on `127.0.0.1` or `[::1]` (RFC 8252 §7.3), never `localhost`. The `201` (§3.2.1) carries the
client secret (`client_secret_expires_at: 0`) and the registration access token, once.

`GET | PUT | DELETE /oauth2/register/{client_id}` (RFC 7592, `RegisteredClients` the one door) answer
only to the registration access token of the client in the path, `Authorization: Bearer`: an
operator's client has no registration, so no token reaches it, and every miss is one `401
invalid_token`. `GET` describes the client without its secret and rotates nothing. `PUT` replaces
the metadata under the same `RegistrationMetadata` (an omitted field takes its default): it needs
`client_id`, refuses the server's own fields (`registration_access_token`,
`registration_client_uri`, `client_secret_expires_at`, `client_id_issued_at`), a `client_secret`
that is not the current one, and a change of client type; it keeps the id, the secret and the
operator's settings, rotates the registration access token and returns the new one once.
`DELETE` deletes the client as the Management API does (`204`), but in its own use case:
`DeleteClient` refuses the client a token was issued to, which is the point here. Both changes
are the client acting as itself in the trail. The Management API shows a client's `registration`
(`initial_access_token_id`, `registered_at`, or null), read with the client (`ReadClients`).

**Unused clients** (§5.4): `MarkRegistrationUsed`, a subscriber to `AccessTokenIssued`, sets a
registration's `first_used_at` with one conditional `UPDATE` (a no-op for an operator's client and
after the first token), so no grant knows about it. `clients:purge-unused`
(`PurgeUnusedRegistrations`, daily, whatever `CLAVIA_CLIENT_REGISTRATION` says) deletes each
self-registered client still unused `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME` days (30) after it
registered, one transaction each, with its own `ClientDeleted`. It reads registration rows only, so
it never reaches an operator's client, and a client used once is kept for good.

**Unvetted clients** (`docs/design/open-client-registration.md`, built in slices): a registration's
`access` (`RegistrationAccess`: `protected`, an initial access token let it in; `open`, nobody did)
is a fact of the row, never read from the token's id. `Clients\VettedClients` is the one question
(`isVetted()`, `mayReach(client, api)`; a client with no registration is the operator's, vetted).
An API accepts unvetted clients only with `allow_openly_registered_clients` (false; refused on a
system API, `409`, and by a check): `ReadRequestedAccess` refuses others before anybody signs in
(`access_denied`), `UserScope` at every code, refresh and device token (`invalid_grant`, nothing
spent). `DescribeBranding`, the second-factor and enrolment pages print nothing of an unvetted
client; the consent screen says nobody checked it, names it as it named itself, names the redirect
URI's host (or says it runs on this device, for a loopback), and neither focuses nor makes primary
either button. An RFC 7592
update changing `client_name` or the redirect URIs withdraws every consent given to the client
(`ConsentRepository::withdrawAllFor()`), in its transaction. `clients:purge-unused` also deletes an
unvetted client never used after `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME` days (1) and one not
issued a token for `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME` (45; never shorter than
`CLAVIA_REFRESH_TOKEN_LIFETIME` and a day, exit 78), its tokens with it. `markUsed()` writes
`last_used_at` at most once a day, in the same conditional `UPDATE` as `first_used_at`; the first
pass reads protected registrations only.

**Open registration** (`CLAVIA_CLIENT_REGISTRATION=open`, `RegisterClientDynamically`, design §5.1): a
request with an `Authorization` header is the protected path whatever the mode (a bad token is `401`,
never an open registration); one without, under `open`: the address's open registrations bounded
(`CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS` per `_OPEN_WINDOW`, counted when a client is made,
`429`), the metadata read under the open policy (`RegistrationMetadata::read(…, Open)`: no
`backchannel_logout_uri`, no `jwks_uri`), unvetted clients never used bounded (`_OPEN_MAX_UNUSED`, `RegistrationFull`,
`503` with `Retry-After: 3600`, logged), then the client and its `open` registration in one
transaction, `ClientRegistered` naming the access. Both address counts key an IPv6 address by its /64
(`RegistrationAddress`). `clavia_client_registrations_total{access, outcome}`. The Management API
shows `registration.access` and filters `GET /api/v1/clients?registration=open`.

### Device authorization (RFC 8628)

`POST /oauth2/device/code` validates like an authorization request (`ReadRequestedAccess` is
shared) and stores the request in Redis: the device code as its digest, the user code as what a
person types. The person approves at `/auth/device`, where the session must come through a
connection the application enables, and roles are checked. The page (`DevicePages`) takes the code,
then names the application, the code and the account, warns that anyone holding the code could be
asking before it lists what the device would get, and names the application again in the answer. An approval is a consent on record.
Polling follows §3.5: `authorization_pending`; `slow_down` adds five seconds for good;
`expired_token` for a minute past expiry. The device code is consumed before any token exists.
User-code guesses are throttled (`UserCodeThrottle`, §5.1).

### Introspection and revocation

- `POST /oauth2/introspect` (RFC 7662) answers only a client that proves itself (a secret or a key), and
  only about a token it has a stake in: its own, or one for an API it holds a grant on.
  Everything else, including unknown, expired, revoked and someone else's, is `{"active":
  false}`.
- `POST /oauth2/revoke` (RFC 7009) lets any client, a public one by its id, give back a token
  issued to it. Another client's token is `invalid_grant`; an unknown one a quiet 200. A refresh
  token takes its family along; an access token goes alone. `token_type_hint` says where to look
  first, never where to look only.

### Access token formats

Every grant mints through `Token\AccessTokenMinter`, which issues the form the token's API
chose (`access_token_format`, opaque by default; a token for no API is always opaque):

- **Opaque**: a 43-character secret the API resolves at introspection.
- **JWT** (RFC 9068): `typ: at+jwt`, signed through `TokenSigner` with the active key, claims
  from `AccessTokenClaims` (`iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti`, `scope`).
  `sub` is the client's id for a client acting as itself; `jti` is the recorded token's id. For
  a person, `auth_time` and `acr` too (RFC 9470 §6.1), from the sign-in that started the token's
  refresh family. No `amr` and no identity claims (userinfo releases those). Then the API's
  **custom claims** (`ResourceServer::$claims`, `Token\ApiClaims`, docs/design/custom-claims.md):
  worked out from the account at each issuance, a refresh included; constants only for a
  machine; nothing for a third-party application; `roles` the names of the person's roles holding
  a permission on this API. Introspection reports the same, worked out when asked, for opaque
  tokens too, so a JWT and its introspection can part ways after a change. A system API takes
  none. Past 32 KiB the grant fails as a signing failure does: a 500 under its reference, nothing
  spent (RFC 6749 §5.2 has no `server_error`).

Both are recorded by the digest of the value handed out, signed before the row is written, so
introspection, revocation, userinfo and the Management API treat them alike, and a signing
failure records nothing. **Revocation cannot reach an API that validates a JWT on its own**: it
accepts it until `exp`, so the access token lifetime bounds a revoked JWT's life there. The
OpenAPI document says so where the format is chosen.

### OpenID Connect

- **ID tokens** carry `sub` and protocol claims (`iss`, `aud`, `exp`, `iat`, `nonce`,
  `auth_time`, `amr`, `acr`, `sid`, `at_hash`), then the application's custom claims meant for
  them, and nothing else. What a scope releases (`IdentityClaims::of()`) is served by
  `/oidc/userinfo` alone, followed there by the custom claims meant for userinfo; an unknown value
  is left out, never null. `auth_time` and `amr` come from the session that approved the code.
- **An application's custom claims** (`Client::$claims`, `Oidc\ApplicationClaims`,
  docs/design/custom-claims.md): each `{name, source, value?, in}` goes to the ID token,
  userinfo or both, worked out from the account at issuance or at each request. A first-party
  application's only (refused for a third-party one, never set by dynamic registration); `roles`
  is not a name it may use, and the `roles` source gives all of the person's roles. A custom claim
  never replaces a protocol or standard claim: its name is never reserved, and both places add it
  after them.
- **Levels** (`AuthenticationLevel`, design in `docs/design/mfa-policies.md`): `acr` is worked
  out from `amr`, never stored. Two values: the PAPE multi-factor URI (`amr` has `mfa`), then
  `phr` (and a passkey, `hwk` or `swk`). One factor has no `acr`. No `phrh`: passkeys are
  registered without attestation, so a key's hardware is only its authenticator's word. Every token issued for a person keeps how they signed in (`auth_time`,
  `amr`, never the `sid`): a refresh family keeps its first sign-in, so its access tokens all say
  the same, and introspection reports `auth_time` and `acr` (RFC 9470 §6.2).
- **Discovery** (`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`)
  names only what exists, and states every field whose default differs from the server.
  `ProviderMetadata` holds the paths; grant types and client authentication methods are read
  from `IssueToken`, so they cannot drift. `OidcTest` fetches every endpoint advertised.
- **`offline_access`** (OIDC Core §11, `OidcScope::OFFLINE_ACCESS`, #291) is among `CLAVIA_SCOPES_SUPPORTED`'s
  defaults, so it is advertised and accepted, with or without an `audience`, and shown by the consent screen like
  any scope. It changes no decision: a refresh token follows the client's `refresh_token` grant, as §11 allows
  ("Refresh Tokens MAY be granted in other contexts"), never the scope; the scope is only recorded on the grant
  and its tokens, and a refresh keeps it within the ceiling.
- **Signing**: see [Signing keys](#signing-keys).

### Sign-out

- **RP-Initiated Logout** (`/oidc/logout`, `EndSession`): the session ends at once when
  `id_token_hint` is an ID token (`typ: JWT`), verifies against the published keys (retired
  ones included), names this issuer, and its `sub` is the session's person; the hint's expiry
  is not checked. Anything less
  shows a confirmation page whose form posts back (`confirmed=yes`, read from a POST only). The
  browser then goes to a registered `post_logout_redirect_uri` of the client (exact match, with
  `state`), or to the sign-in page.
- **Back-channel logout**: a session ended by any means (the logout endpoints, an operator,
  deactivation, deletion) dispatches `SessionsEnded`. The `BackChannelLogout` subscriber
  queues one delivery per application that was issued a code through that session and
  registered a `backchannel_logout_uri`. A logout token (`typ: logout+jwt`, `sid`, `events`) is
  posted after the response, best effort, logged on failure, never retried. A session that
  expires, or is replaced by a new sign-in, is not reported.

### Management API

Contract-first. `docs/openapi/management-api.yaml` (OpenAPI 3.0.3, written by hand) is the
source of truth. `ManagementApiMiddleware` checks every request in one order:

1. credentials (`AccessTokenCredentials`, the `Authorization` header only: `Bearer`, or `DPoP` with
   its proof);
2. the token: live, issued for the Management API (`aud` before any scope), its subject still
   active, and — when the Management API's own `mfa_policy` asks for a level — a person's token
   from a sign-in meeting it (MFA for `required`, `phr` for `phishing_resistant`), or
   `401 insufficient_user_authentication` with the `acr_values` to ask for (RFC 9470 §3; a
   machine token is not concerned; `seed-dev` turns `required` on);
3. the scope named by the operation's `security` requirement (there is no second list). A
   scope a *field* needs (`app_metadata` on a user needs `update:users_app_metadata`, since it
   feeds claims and authorization) is checked by the handler with `ManagementCaller::require()`,
   is marked by `ManagementPermission::isRequiredByAField()`, and is named in the operation's
   description; refused, it is the same `403`, before anything changes;
4. the request against the contract: a parameter twice, unreadable JSON or bad
   percent-encoding is 400; not JSON is 415; anything the contract refuses is 400 too, with every
   violation listed (at most fifty): a request built wrong (RFC 9110 §15.5.1). A well-formed
   request a domain rule refuses is 422 (`ContractViolation::REFUSED`, the fault pointed at). A
   parameter the handler must read itself and finds malformed is `MalformedParameter`, 400.

Handlers then read a `ManagementRequest`, call one use case and render with `ManagementViews`.
The middleware maps expected refusals: `NotFound` is 404; `Conflict`, `AlreadyExists` and
`SystemApiProtected` are 409. Errors are RFC 9457 problem documents (`type`, `title`, `status`,
`detail`, `errors[]` with a `pointer` or `parameter`); bearer refusals stay RFC 6750 documents.
No error repeats the value at fault (a `409` names the kind of thing taken, never its name or
address: `ConflictMessagesTest`), and nothing is cacheable. Lists are
`{items, total, page, per_page}`, newest first, with a case-insensitive literal search. A list's
own filters are joined to the search in its repository (`Search::narrowedBy()`), each in its double too;
a period is two `format: date-time` parameters (`since`/`until`, `created_since`/`created_until`,
read by `ManagementRequest::instant()`), the start included and the end excluded, `422` when it
ends before it starts (`AuditQuery`, `UserQuery`). `total` counts every match, so `per_page=1`
counts (#449: the accounts created in a period; the sign-ins whose `amr` lists `mfa`). The lists of
users, clients and roles take `ids` (#453: at most 100, none twice, an unknown one left out, the other
parameters applying; `Paging::ids()`, `Search::among()`, `UserQuery::$ids` and the clients' and roles'
`page(…, $ids)`), an exploded query array (`?ids=a&ids=b`), never comma-joined, since a client id may
hold a comma. A
collection small by nature (an account's roles) is a plain array. Acceptance tests check every
response against the document (`ManagementFixtures::api()`).

The document is also the published reference, so it reads as one: each `summary` is a short label
and each tag has an `x-displayName` (`OpenApiDocumentationTest`, for every document in `docs/openapi`); each request body, success
response and shared refusal has an example, named in `components/examples` and reused across
operations (one cast: Ada, Acme Reports, the Reports API), and `OpenApiExamplesTest` validates
every example against its schema with this validator, so none drifts from the contract. Example
secrets say they are not real. `info.version` is the API's own version (`1`, the `v1` of its
paths), never the server release. The Docs workflow publishes the reference (`docs/site/`, Scalar
pinned) to GitHub Pages for each release, `/vX.Y.Z/` and the root following the newest stable one
(`docs/RELEASING.md` §6).

**The guides** (`docs/guides/*.md`, #98) come before the reference: getting a token, scopes and
roles, errors and stepping up, paging and search, DPoP, registering clients, tenants, and fine-grained
authorization (for an API's developer: its token, decisions, search, relationships). They are written for
someone calling the API, and checked against a running server; `README.md` orders them, and the
introduction (`info.description`) links each one. They are published with the reference, from the
same tag (`docs/site/guide.html`). `ManagementGuidesTest` fails when one names an operation, a scope,
a console command or a setting that does not exist, a real host, or a heading another lacks; a
change to what a guide describes changes the guide.

The validator is Clavia's own (`Adapter\Primary\Http\OpenApi`). What it cannot enforce, it
refuses at load (unknown keywords, OpenAPI 3.1 forms, external references, unsupported parameter
styles). A body is JSON; or a request's form (`application/x-www-form-urlencoded`, `FormBody`, #169),
read as named strings, so only an `object` of `type: string` properties (or `allOf` of strings, a
reference with its description), or `allOf`/`anyOf`/`oneOf` of such objects, may describe one; or opaque bytes, `{type: string, format: binary}`. Any other media type
is refused at load. It reports every violation, never repeats a value, coerces exactly (`"02"` is
not an integer), and is strict where the specification is loose (undescribed query parameters, a
body sent to an operation without one, a single value or a form field sent twice).

### The authorization server's document

`docs/openapi/authorization-server.yaml` (#93, `docs/design/authorization-server-openapi.md`)
describes every endpoint of `auth.{domain}` an application or an API calls: token (one operation, a
`oneOf` per grant), PAR, introspection, revocation, device code, registration (RFC 7591, 7592),
userinfo, the JWKS, both discovery documents, and the browser's two, authorize and end session
(their parameters and refusals; a redirect's `Location` checked for presence, pages opaque HTML).
Forms in (`FormBody`), RFC 6749 §5.2 error documents out, with the codes each endpoint gives.

**It describes, it never gates**: nothing at runtime reads it, so the handlers keep RFC 6749's
shapes and order (client authentication before the grant). It is kept true by tests:
- every acceptance answer to `auth.*` that matches one of its operations is checked against it
  (`AuthorizationServerContract`, from `AcceptanceTestCase::request()`); requests are not checked;
- `AuthorizationServerCoverageTest`: its operations and the routes under `/oauth2`, `/oidc` and
  `/.well-known` are the same set, registration's included;
- `DiscoveryAgreesWithDocumentTest`: discovery's grant types, response types, client authentication
  methods (introspection's are only those with a secret), PKCE methods and DPoP algorithms are the
  document's enums, and the token request has one schema per grant;
- `OpenApiDocumentationTest` and `OpenApiExamplesTest`, as for the Management API.

A new endpoint, a grant, a refusal code or a header is a change to this document too. It is published
beside the Management API's reference (Scalar's switcher, `#authorization-server/…`), from the
same tag, and the guides link its operations (`ManagementGuidesTest` checks each link lands on one).

### Bulk jobs on the users

`POST /api/v1/jobs/users-imports` (`create:users`, `?connection=` a pool) takes NDJSON, one account
per line, at most 10,000 lines and 5 MiB, and only queues a `UserJob` (`QueueUserImport`): the
body is opaque to the contract (`application/x-ndjson`, `{type: string, format: binary}`, the
validator's opaque bytes), and nothing is read line by line in the request.
`bin/clavia jobs:run` (`RunUserJobs`, every minute) claims queued jobs one by one (`FOR UPDATE SKIP
LOCKED`, so workers never share one), and takes each line in its own transaction: `ImportLine`
holds it to the API's rules for a new user, with a `password_hash` instead of a password (only a
hash `PasswordHasher::canVerify()`, so PBKDF2 at any count from 1,000; a plaintext `password` or
any other member refuses the line), and an address already in the pool is refused, never updated.
Refused lines are reported by number and reason (`invalid_json`, `invalid_field`,
`unsupported_hash`, `already_exists`), never content, the first thousand listed. Each account is a
`UserCreated` by the caller who queued the job (its `Actor` is kept on the job). A finished job keeps
no input (a database check), only its report, `GET /api/v1/jobs/{job_id}` (`read:users`), for seven
days. A job running for an hour has lost its worker and is failed. Password sign-in replaces a hash
`needsRehash()` at today's count, which is how an imported one reaches 600,000 iterations.

**Exports** (`POST /api/v1/jobs/users-exports`, `read:users`, `?connection=` any connection, the
default pool without one; `QueueUserExport`) are jobs too, with no input (a database check).
`jobs:run` writes the connection out (`Export\ExportUsers`, by id a page at a time,
`UserRepository::inConnection()`) in the shape an import line takes, plus `user_id`, `connection`,
`created_at` and `updated_at`, which `ImportLine` ignores, so an export imports as it is. **Never a
password hash**, nor a factor, a passkey, a linked identity or a session. In one transaction the job
completes (`summary.total` the accounts written), its output is kept in `user_job_outputs` (apart from
the job row, which every status read loads; deleted with the job) and `UsersExported` is dispatched
(`user.exported`, the connection as target, the count, never who). `GET /api/v1/jobs/{job_id}/output`
(`read:users`) downloads it: `409` until the export is completed, `404` for an import.

**One door for an imported account**: `Import\UserImport` (`ImportUser`) reads a line, checks
the pool, and creates the account in its own transaction, or answers an `ImportRefusal` (the codes
above, and `invalid_connection`). `RunUserJobs` calls it for each line of a job; so does
`bin/clavia users:import-sqs` (`ImportUsersFromSqsCommand`, #108), a primary adapter reading one
account per SQS message (the `connection` attribute names the pool), through `Cli\Sqs\QueueMessages`,
a small interface of the adapter's own (`SqsQueueMessages` over `aws/aws-sdk-php`, a Composer
suggestion; `FakeQueueMessages` in tests). A refusal is final: the message is deleted and logged by
id and code, never body. An unexpected failure leaves it for the queue's redrive policy. The shell
acts, so the trail records the system.

### Webhooks

Design in `docs/design/webhooks.md`, built in slices.
`GET|POST /api/v1/webhooks`, `GET|PATCH|DELETE /api/v1/webhooks/{id}` and `POST …/rotate-secret`
(`read|create|update|delete:webhooks`) manage up to twenty endpoints (`Management\Webhooks\*`).
Creating one, or changing its `url` or `events`, also needs `read:audit_events`, checked by the
handler: streaming the trail is reading it. The URL goes through `OutboundUrlPolicy` at
registration (`WebhookUrl`); an unknown event type is `422`; a 21st endpoint `409`. The secret is
generated by `WebhookSecrets`, sealed with `SecretCipher`, and returned once (`201`, and at
rotation); the trail records the URL's host only (its path may carry a receiver's own token), and
the fields a change touched, never a value.

**Delivery is an outbox.** `Audit::record()` appends the event, then
`WebhookDeliveryRepository::enqueueFor()` writes one pending delivery per enabled endpoint whose
filter matches, in the same transaction (one `INSERT … SELECT`): a rolled-back change sends
nothing, a committed one is never lost. `bin/clavia webhooks:deliver` (`DeliverWebhooks`, every
minute, a 50-second budget) claims **endpoints**, not deliveries (`FOR UPDATE SKIP LOCKED`, a
30-second claim), so one worker sends an endpoint's deliveries one at a time; a failure stops that
endpoint for the run. The endpoint is read again before each attempt, never held locked across a send, so a new
URL or a switch-off applies from the next delivery of the run (#460). The body is the audit event as `AuditEventDocument` renders it (the
Management API's own), in a Standard Webhooks envelope (`{type, timestamp, data}`), with
`webhook-id` (the audit event's id), `webhook-timestamp` and `webhook-signature`
(`StandardWebhookSignature`: both secrets during a rotation). `HttpWebhookSender` holds the URL to
the policy again (`refused_url`), connects to the addresses checked, follows no redirect, and never
downloads more than `HttpClientFactory::MAX_DOWNLOAD_BYTES` of the answer, which it closes unread (the shared client's options: cURL, pinned, never streamed). Failures retry on `RetrySchedule` (5 s … 10 h, ±10 %)
and end `abandoned` after the eighth attempt; a switched-off endpoint's deliveries and those whose
event was purged are abandoned at once; ended deliveries go after seven days, and a purged audit
event takes its pending ones along (a cascade).

**Operating them.** `GET …/deliveries` (`read:webhooks` and `read:audit_events`: it names the events
sent) is the log, newest first: status, attempts,
the last status code, duration and failure category, never a body. `POST …/test` (`update:webhooks`
and `read:audit_events`; `409` for an endpoint switched off) records `webhook.tested`, which the
outbox queues for its target endpoint alone: `EventFilter` never matches it, even `*`, and refuses
it by name. Each attempt moves the endpoint's `failing_since` (a conditional write, set by the first
failure, cleared by a success; `save()` resets it only when the endpoint is switched on or off);
one failing `WebhookEndpoint::DEAD_AFTER_DAYS` (5) is switched off by the worker
(`disableIfFailingSince()`, `disabled_reason: failing`, `WebhookDisabled`, `webhook.disabled` by the
system, `reason: failing` and `days`) until an operator switches it on. **The switch is its own event**
(#448): an operator's `is_enabled` is never a field of `webhook.updated` (which lists only `url`,
`description`, `events`), but `webhook.disabled` with `reason: operator` (`WebhookDisabledReason` on the
event) or `webhook.enabled` (`WebhookEnabled`); restating the state it is in switches and records
nothing (`enabled()` returns the endpoint unchanged). An operator's change and a rotation read the endpoint locked (`lockForChange()`) and save it in
one transaction, so the worker's switch-off is never saved over by an older copy (#451). `disabled_at` says since when it is off, set by
both paths (the worker's conditional write included), cleared when switched on, null while on (a
database check) and for one an operator switched off before it was kept (migration `0068` filled only
the worker's, from its `webhook.disabled`). Both events are deliverable like any other: neither is
caused by a delivery, so a `*` subscriber cannot loop. The payload is in the contract as `WebhookPayload`, with
a signed example `WebhookPayloadDocumentationTest` verifies.

### SCIM provisioning

Design in `docs/design/scim-provisioning.md` (RFC 7643, RFC 7644), built in slices. A directory
(Entra ID, Okta, Google Workspace) holds a **provisioning token** (`Domain\Provisioning\ProvisioningToken`)
for **one connection**, a pool or an enterprise connection (`ConnectionStrategy::isProvisionable()`:
database, OIDC, SAML; never social or `email`), where every account it reaches lives. A token is
its own kind, like an initial access token: a 43-character secret shown once and stored as its
digest, a description, an expiry (a day to two years, a year by default, `expiring_soon` within
thirty days), a revocation, and its options (`subject_attribute`, `externalId` or `userName`;
`addresses_trusted`; `delete_deactivates`). It goes with its connection (a cascade). The Management
API issues it (`POST /api/v1/provisioning-tokens`, `create:provisioning_tokens`, `422` for any
other connection, never naming it), with the base URL (the tenant's `TenantHosts::$scimBaseUrl`) in the `201`;
lists (`?connection=`), reads and revokes it (`read|delete:provisioning_tokens`;
`provisioning_token.issued|revoked`).

`ProvisioningMiddleware` fronts every `/scim/v2/*` route (`AuthenticateProvisioningToken`): an
address past `CLAVIA_TOKEN_MAX_FAILURES` failed tokens within `CLAVIA_TOKEN_FAILURE_WINDOW` (the
machine endpoints' `ClientFailureThrottle`, by address only) is `429` with `Retry-After` before
anything is read; then exactly one `Authorization: Bearer` (`ProvisioningCredentials`: no DPoP, no
query or form) looked up by digest. Missing, malformed, unknown, expired, revoked, or a token whose
connection is gone is one `401` document (`WWW-Authenticate: Bearer realm="scim"`, with
`error="invalid_token"` when one was presented). A wrong token counts; a usable one never does, nor
a genuine one whose connection went away. The caller (`ProvisioningCaller`: the token and its
connection) is attached for the handlers (`ScimRequest`), and the trail names the token. Every answer
is `application/scim+json`, `no-store` (`ScimResponder`), errors RFC 7644 §3.12 documents (`status`
a string, never a value sent). `/ServiceProviderConfig` states only what is built (filtering, PATCH,
ETags; no bulk, sort or password change); `/ResourceTypes` and `/Schemas` (`ScimCatalogue`)
list `User` and the attributes kept; `/Bulk` and `/Me` are `501`; any other path is a SCIM `404`,
behind the token like the rest.

**Users** (`Application\Provisioning\Users`): `POST /scim/v2/Users` (`CreateScimUser`) reads the body
(`ScimBody`: `application/scim+json` or `application/json`, 1 MiB, one object, `400 invalidSyntax` or
`413`) as a `ScimUser` (RFC 7643 §4.1: `userName`, `externalId`, `active`, `displayName`, `name`,
`nickName`, `locale`, `emails`; names case-insensitive; anything else ignored; `password` refused;
`400 invalidValue` naming the attribute), then, in one transaction, the account (`User::provision()`:
no password, the address the primary email or a `userName` that is one, verified only when the token
says `addresses_trusted`), its `ProvisionedAccount` (`userName` unique per connection ignoring case,
`externalId` exactly) and, in an OIDC or SAML connection, its `ExternalIdentity` `(connection,
subject)` from the token's `subject_attribute` (missing is `400`), so the first sign-in finds it.
`UserCreated` names the token. A taken address, `userName`, `externalId` or subject is `409
uniqueness` naming the attribute, and leaves nothing. `GET /Users/{id}` and `GET /Users` (`ReadScimUsers`)
read only the accounts provisioned into the token's connection (anything else is `404`), with
`ScimFilter` (`eq` on `userName`, `externalId`, `id`, `emails.value`, joined by `and`; `400
invalidFilter` otherwise), `startIndex` and `count` (100 by default, 200 at most), oldest first.
**`require_provisioning`** on an OIDC or SAML connection (Management API) makes `ResolveExternalAccount`
refuse any identity without a provisioned account there (`ExternalSignInFailure::NotProvisioned`,
`not_provisioned` in the trail, worded as unavailable), linking and creating nothing.

**Changes** (`/Users/{id}`): `PUT` (`ReplaceScimUser`) makes the account the resource sent (an
optional attribute left out is cleared; the picture, which SCIM does not manage, is kept; the
address follows the primary email, verified as at creation; `userName`, `externalId` and, in an
enterprise connection, the identity's subject move with it, the storage deciding uniqueness), in one
transaction with `UserChanged` naming what changed. `PATCH` (`PatchScimUser`) applies `ScimPatch`
(`add`, `replace`, `remove`; no path, `attr`, `attr.sub`, `emails[type eq "work"].value`,
`emails[primary eq true].value`; an extension's path changes nothing; `"True"`/`"False"` for `active`
only; `400 invalidSyntax`, `invalidPath` or `noTarget`) to the resource as it stands
(`ScimUser::of()->toJson()`, the address as the primary `work` email), then replaces with the result,
so it can do nothing a `PUT` could not. **`active: false` is an operator's deactivation**:
`SignOutEverywhere` ends every session (`ended_everywhere`, back-channel logout) once committed, and
tokens stop where the account is re-checked. `DELETE` (`DeleteScimUser`) deletes the account like the
Management API, or deactivates it with the token's `delete_deactivates`. Every resource carries
`meta.version` and `ETag`, a weak tag of its last change to the microsecond
(`ProvisionedUser::version()`); `If-Match` (`*`, weak or strong tags) on `PUT`, `PATCH` and `DELETE`
is `412` when stale.

**Groups** (`/scim/v2/Groups`, `Application\Provisioning\Groups`): a `ScimGroup` per connection,
`displayName` unique ignoring case and `externalId` exactly, its members accounts provisioned into
the same connection (`GroupMembers`; anything else is `400`, never naming which). Create, read, list
(`filter` on `displayName`, `externalId`, `id`; `excludedAttributes=members`), `PUT`, `PATCH` (the
same `ScimPatch`: `add` to `members`, `remove` of `members[value eq "…"]`, `replace`) and `DELETE`,
with ETags as for users. **A group grants a role** through `GroupRoles`, in the same transaction as the
change: for each person it reaches, the wanted roles are the **provisionable** roles named exactly as
one of their groups; a group grant is a `user_roles` row `by_hand` false (`grantThroughGroup`), taken
back only if a group gave it (`withdrawGroupGrant`), so a role an operator gave stays; an operator's
`assign` makes it `by_hand`, their `unassign` takes it whatever gave it (a later group change gives it
back). Each change is `RoleGiven` or `RoleTaken` by the directory. An operator renaming a role or
switching `provisionable` (`UpdateRole`) works out again everyone a group of the old or new name reaches.
A provisionable role holding a permission on a system API is refused when the role is defined, given a
permission, or switched (`Role::define()`, `GrantedPermission::$onSystemApi`), and by the database
(`provisionable_role_check`): no group can make anyone an administrator of this server.

### Metrics

Prometheus metrics (#23), on by default (`CLAVIA_METRICS_ENABLED`). The port is
`Application\Port\Metrics` (`count`, `observe`, `samples`); the catalogue is `Application\Metrics\Metric`,
each metric with fixed labels whose values are kinds (`LabelValue`: a safe alphabet, 64 characters),
never an account, a client or an address. What records:
- `MetricsSubscriber`, an event subscriber: tokens issued by grant, sessions by `amr`, refusals by
  reason and factor;
- `OAuth2Responder`: every OAuth error it answers or redirects, by endpoint and code;
- `CountingMailer`, wrapping the mailer: `sent` or `failed`;
- `MetricsMiddleware`: request latency by route name, method and status.

`RedisMetrics` keeps a hash per metric (a histogram's cumulative buckets, sum and count), buffers a
request's samples, and asks the deferred tasks for one pipelined flush whenever it holds samples
again; a failed write is logged and dropped. `/metrics` (`MetricsHandler`, text format 0.0.4)
answers only a request carrying the FastCGI parameter `CLAVIA_LISTENER=internal`, which only Caddy's
`:8081` site sets (a client's headers reach PHP as `HTTP_*`), and both hosts answer it `404` at Caddy.

### Domain events and the audit trail

A use case says what happened; it does not decide what follows. It dispatches a domain event
(past tense, typed with domain objects, never a secret) through `DomainEvents`, right after the
change. Subscribers (`Application\Event\EventSubscriber`, listed in
`ConfigProvider::EVENT_SUBSCRIBERS`) do the rest: the four audit trails
(`Application\Audit\Trail\{Authentication,Authorization,Configuration,Directory}Trail`) and
back-channel logout. The port is implemented on PSR-14 (`Adapter\Secondary\Events`).

- **Dispatch is synchronous, inside the use case's transaction**, so a rolled-back change leaves
  no event, and a subscriber's failure fails the use case. Work for other servers is deferred by
  its subscriber (`DeferredTasks`). A refusal worth recording (a wrong password, a replayed code)
  is dispatched outside any transaction that would roll it back. **A use case that dispatches holds
  a `TransactionManager`** and saves the change and dispatches its event in one `transactional()`
  (#459): `EventsInTheirTransactionTest` fails on one that does not, unless it is listed there with
  its reason (a refusal; a session, which lives in Redis; a mail sent). What no transaction covers
  (ending sessions, calling OpenFGA or a provider, hashing a password) is done before or after it,
  never inside.
- **Who acted comes from the request.** `AuditContext` is filled at the edge: origin and user
  agent by `AuditContextMiddleware`, the Management API caller by `ManagementApiMiddleware`, a
  directory by `ProvisioningMiddleware` (`Actor::provisioning()`, kind `provisioning`, naming its
  token). The shell leaves it empty, so the system is the actor.
- **The trail holds facts, never secrets.** Detail names containing `secret`, `password`,
  `token`, `credential`, `assertion`, `verifier`, `private` or `cookie` are refused with a
  `LogicException`. A change lists the fields it touched, not their values.
- **The trail is append-only**: a database trigger refuses `UPDATE`, and the only deletion is
  `audit:purge`, by age. It is read at `GET /api/v1/audit-events` (`read:audit_events`), filtered
  by type, actor, client, target, outcome, period and `amr` (a method `details.amr` lists, by
  containment and `ix_audit_events_amr`; the contract's `AuthenticationMethod` enum, kept the
  domain's by `ManagementContractTest`, never free text).
- **Every domain event is recorded by exactly one trail.** `AuditTrailsTest` fails otherwise.

### Signing keys

The port everything that issues a token goes through is **sign**, never **fetch the key**:

```php
interface TokenSigner
{
    public function activeKey(): SigningKeyReference;                             // kid + alg
    public function sign(SigningKeyReference $key, string $signingInput): string; // raw signature
    /** @return list<PublicJwk> */
    public function publicKeys(): array;                                          // the JWKS
}
```

An interface returning a private key could only be implemented by backends that let key material
into memory, which excludes every non-extractable option (cloud KMS, Vault Transit, an HSM), and
those are the ones worth having in production.

- **No JOSE library signs.** The compact JWS is assembled by hand (`CompactJws`) and signed by
  `TokenSigner::sign()`. `web-token/jwt-library` verifies (`JoseSignatureVerifier`: the key
  picked by `kid`, the algorithm the key's, never the header's) and handles JWKs, nothing more.
- **Exactly one class reads a private key**: the backend's own `sign()`. For `postgres` that is
  `PostgresTokenSigner::sign()`; `PostgresSigningKeyStore` generates and seals keys and never
  reads them back.
- **RS256 is spelled out** as RSASSA-PKCS1-v1_5 over SHA-256, because a remote backend must name
  the same primitive: AWS `RSASSA_PKCS1_V1_5_SHA_256`, GCP `RSA_SIGN_PKCS1_*_SHA256`, Azure
  `RS256`.
- **Every remote key is handed a digest**, never the message (AWS with `MessageType=DIGEST`).
  `RemoteTokenSigner` verifies each signature against the published key before returning it.
- **`kid` is the RFC 7638 thumbprint** for every backend: no ARN, project or vault URL is
  published. A remote reference names one immutable key version; an alias is refused at boot.
- **Backends** (`CLAVIA_SIGNING_BACKEND`): `postgres` (the default; the key sealed with
  AES-256-GCM under `CLAVIA_SECRET_ENCRYPTION_KEY`, `kid` as associated data; extractable, so a
  warning in production), `aws-kms`, `gcp-kms`, `azure-key-vault`, or the class name of a
  `RemoteSigningKey` implementation. `CLAVIA_SIGNING_KEY_REF` names the key version,
  `CLAVIA_SIGNING_NEXT_KEY_REF` the next one (published, certified through `signCertificate()`,
  never signing a token; refused with `postgres` and when it names the active or a retired key),
  `CLAVIA_SIGNING_RETIRED_KEY_REFS` the retired ones still published; each checked for its form at
  boot, an alias refused. The SDKs (`aws/aws-sdk-php`,
  `google/auth`) are Composer suggestions; Azure is REST. Nothing calls a provider at boot.
- **Lifecycle** (docs/design/signing-key-rotation.md): **next → active → retired**, at most one
  next and one active key (the database enforces both). The **next key** is published, with its
  certificate, and signs no token: relying parties that pin keys add it before it signs.
  `keys:generate` only when there is no active key, and makes a next key beside it;
  `keys:generate --next` (`PrepareNextSigningKey`) makes one for a server that has none (an
  upgrade). `keys:rotate` promotes the next key (a fresh key when there is none), retires the
  active key for `RotateSigningKey::grace()` (twice the longest token lifetime plus a day), and
  makes a new next key, in one transaction that locks the active key then the next. The JWKS
  lists active, next, retired (a library given a token without `kid` may take the first key);
  the list next, active, retired. The Management API does what `keys:list`, `keys:rotate` and
  `keys:generate --next` do (`GET /api/v1/signing-keys`, `read:signing_keys`;
  `POST /api/v1/signing-keys/rotate` and `POST /api/v1/signing-keys/next`,
  `create:signing_keys`), naming keys by `kid`, algorithm, place in the rotation and
  certificate, never by private material; with a remote backend all three answer `409` for the
  system tenant, whose keys the provider keeps (`KeyCustody`), and serve every other tenant's. The list gives the active key `retires_until` (#431): when it would leave
  the JWKS were the keys rotated now, `SigningKey::publishedUntilIfRetiredAt()` with the rotation's own
  grace (`Bootstrap\SigningKeyGrace`, the one place it is worked out from the settings). Nothing creates a key on first use: issuing without one is
  `NoActiveSigningKey`, a loud error. With a remote backend, rotation is the operator's: the next
  key becomes the reference, the old one is listed as retired until its tokens expire, and a new
  next key is named. The JWKS and discovery
  cache lifetimes (`PublishSigningKeys::CACHE_MAX_AGE`, `DiscoveryHandler::CACHE_MAX_AGE`) are
  part of that reasoning.
- **Encryption keys** (#395, docs/design/encrypted-request-objects.md §4): the keys a client encrypts a request
  object to, RSA 3072 for RSA-OAEP-256, in a table of their own (`oidc_encryption_keys`, never a `use` on the signing
  keys: no query of one can reach the other). `EncryptionKey` goes **next → active → retired** like a signing key, at
  most one active and one next (the database enforces both); the JWKS lists the active then the next key after the
  signing keys (`use: enc`, no `x5c`); a retired key leaves it at once and decrypts until `decrypts_until`
  (`CLAVIA_ENCRYPTION_KEY_GRACE_DAYS`, 7). The ports: `EncryptionKeyStore` (make, lock, save, list; `postgres` only)
  and `EncryptionKeys` (`publicKeys()`, `decryptKey(kid, encryptedKey)`, one `DecryptionFailed` whatever went wrong).
  `PostgresEncryptionKeys::decryptKey()` is the one place an encryption key's private half is opened (sealed under
  `encryption-key:<kid>`). **With a KMS** (#396) the keys never come here: `CLAVIA_ENCRYPTION_KEY_REF`,
  `_NEXT_KEY_REF`, `_RETIRED_KEY_REFS` name them at the signing backend's provider (a built-in KMS only, refused with
  `postgres`; held to the provider's form at boot, `Bootstrap\EncryptionKeyReferences`, an alias is exit 78), and
  `Signing\Remote\RemoteEncryptionKeys` publishes the active and next keys from their public halves (cached by
  reference, `PublicKeyCache::encryptionKey()`) and hands the provider one content key to decrypt with OAEP SHA-256
  through `RemoteDecryptionKey` (AWS, GCP, Azure; generalised out of `Saml\Remote`, which uses the same ones);
  rotation is the operator's, moving the references; none named is `NoEncryptionKeys`. A provider that cannot be read
  takes the encryption keys out of the JWKS, never the signing keys (`JwksHandler` logs it). `GenerateEncryptionKeys` (the plural:
  `GenerateEncryptionKey` is `secrets:generate-key`'s), `PrepareNextEncryptionKey`, `RotateEncryptionKey`,
  `ListEncryptionKeys`; the console's `encryption-keys:*` and `GET /api/v1/encryption-keys`, `POST …/rotate`,
  `POST …/next` (`read:signing_keys`, `create:signing_keys`; `409` with a remote backend). Rotated apart from the
  signing keys. `encryption_key.created`, `encryption_key.rotated`.
- **Revocation** (#371, docs/design/signing-key-rotation.md §5.2, §5.3): a key that may be compromised
  is **revoked**: out of the JWKS at once (`published_until` becomes `revoked_at`), never published,
  promoted nor signing again, its row kept. Clavia refuses what it recorded under it in the same
  transaction: every JWT access token carries the `kid` that signed it (`oauth2_access_tokens.signing_kid`,
  `AccessToken::$signingKid`), and `AccessTokenRepository::revokeSignedBy()` revokes them, older rows
  without one by the key's active window on an API that takes JWTs. ID token hints fail at end-session on
  their own, verified against the published keys. **Rotate and revoke** (`RotateAndRevokeSigningKey`,
  `keys:rotate --revoke`, `POST /api/v1/signing-keys/rotate` with `{"revoke": true}`) makes a **fresh**
  key active, never the next key (the same compromise exposed it), revokes the active and next keys and
  makes a new next one; `RevokeSigningKey` (`keys:revoke <kid>`, `POST /api/v1/signing-keys/{kid}/revoke`)
  revokes a retired key and refuses the active and next ones (`409`). Both need `delete:signing_keys`,
  rotate and revoke `create:signing_keys` as well (checked by the handler for `revoke`); `409` on a remote
  backend. Sessions and refresh tokens are left alone. Recorded as `signing_key.revoked`. **A dry run**
  (#431, `PreviewSigningKeyRevocation`, `GET /api/v1/signing-keys/{kid}/revocation`, `read:signing_keys`,
  on demand only, `404` unknown, `409` remote) counts what a revocation would revoke, revoking nothing:
  `AccessTokenRepository::countSignedBy()`, over the revocation's own conditions (one SQL predicate both
  statements are built from), the rows with the `kid` exact and the older ones, by the key's window
  (`SigningKey::signingWindow()`, which both revocations read too), an estimate; a next or a revoked key
  counts nothing.
- **Certificates** (#364): every token signing key has a self-signed X.509 certificate, for relying
  parties that verify with one, published in the JWKS as `x5c` and `x5t#S256` (RFC 7517 §4.7, §4.9)
  and listed by the Management API with its SHA-1 and SHA-256 fingerprints. The port is
  `SigningKeyCertificates`, one adapter for every backend (`Signing\X509\SelfSignedSigningKeyCertificates`):
  a certificate needs its own key's signature, so the `TBSCertificate` is signed through
  `TokenSigner::signCertificate()` (RS256 is `sha256WithRSAEncryption`), which takes the active or the
  next key and **only a DER `SEQUENCE`** (first byte `0x30`, which no base64url JWS signing input can
  be): only the active key signs a token, through `sign()`, and the next key signs nothing but its own
  certificate. It is built the first time the key's certificate is asked for while it is next or
  active (the JWKS, the list, or the rotation or generation that made the key), and
  kept for good in `oidc_signing_key_certificates` by `kid` (the first writer wins). A key retired
  before then has none, and is published without `x5c`; a signer that refuses leaves the key without
  one until the next request. `CN=<issuer host>`, ten years, `keyUsage` `digitalSignature`.
- **SAML service provider keys** (`docs/design/saml-connections.md` §2, §5.1) follow the same rule
  behind their own port, `Saml\ServiceProviderKeys`: it signs (the current signing key, RSASSA-PKCS1-v1_5
  over SHA-256) and decrypts a content key (an encryption key, next, current or retired, RSA-OAEP
  only), and never returns a private key. One pair, RSA 3072, for the deployment: a signing key and
  an encryption key (one key, one usage), each published as a self-signed certificate built by hand
  (`Signing\X509\SelfSignedCertificate`, the encryption key's signed by the signing key, a known
  answer pinned). With `CLAVIA_SAML_KEY_BACKEND=postgres` they are sealed under `saml-sp:<kid>` and
  opened only in `PostgresServiceProviderKeys::sign()` and `decryptKey()`; `PostgresServiceProviderKeyStore`
  makes and seals them. With `aws-kms`, `gcp-kms` or `azure-key-vault` they never exist here
  (`Saml\Remote\RemoteServiceProviderKeys`): `CLAVIA_SAML_SIGNING_KEY_REF` and
  `CLAVIA_SAML_ENCRYPTION_KEY_REF` name them (a `NEXT_` pair, `RETIRED_ENCRYPTION_KEY_REFS`), each
  checked for its provider's form when the settings load (`Bootstrap\SamlKeyReferences`, an alias
  is exit 78, no provider called); signing reuses the token signers' keys (a digest, the signature
  verified before use), decrypting is `Signing\Remote\RemoteDecryptionKey` beside them (the encryption keys' too);
  certificates are built once
  through the KMS and kept in `saml_remote_certificates`, so the metadata never calls it; there is no
  store, and `POST /api/v1/saml-keys/rotate` is `409`. Rotation (postgres) is a rollover in steps
  (`RotateServiceProviderKeys`, `saml-keys:rotate`, `POST /api/v1/saml-keys/rotate`): a next pair
  published, promoted after `CLAVIA_SAML_KEY_OVERLAP_DAYS` (14), the old pair retired, deleted after
  as long again. `GET /api/v1/saml-keys` (`read:signing_keys`) shows certificates, never keys.

## Security invariants

These follow from the RFCs and from mistakes already made once. Breaking one is a security bug.

**Protocol**

- PKCE is mandatory with S256; `plain` does not exist. The single exception is per client and
  off by default: a confidential client registered with `require_pkce: false` may omit PKCE
  from an OpenID Connect request carrying a `nonce` (OAuth 2.1 §7.5.1); a verifier presented for
  such a code is `invalid_grant`. A public client can never be relieved of PKCE (domain rule and
  database check).
- Authorization codes are single use, short-lived, and bound to the client, the redirect URI and
  the challenge. Redirect URIs are registered and matched exactly: no normalisation, prefix or
  wildcard, and a URI is appended to, never parsed and rebuilt. **The one exception** (RFC 8252
  §7.3, `Client::hasRedirectUri()`): a public client's URI registered on `http://127.0.0.1` or
  `http://[::1]` without a port matches the same string with a port (1–65535, as written) inserted
  after the host; never `localhost` by name, never a confidential client, never a port registered,
  and everything else byte for byte. Its CSP origin is `…:*` (`redirectOrigins()`). The code stays
  bound to the URI it was issued for, port included.
- Refresh tokens rotate on every use; a replay revokes the family. No grace period.
- Client credentials: confidential clients only, no refresh token, no subject.
- A client that registered itself (RFC 7591) is third-party: its id is generated so, whatever the
  request says, and a third-party client never gets a token for a system API. One that registered
  with no initial access token is **unvetted** (`RegistrationAccess::Open`): it reaches only an API
  that sets `allow_openly_registered_clients`, never a system one, checked at authorize, redemption
  and refresh; its name and look never reach a sign-in page.
- Failures at the machine endpoints are counted per client address, and per client only once it
  has proved itself with a secret: nobody locks a client out by sending its id.
- A scope means nothing without an audience: check `aud` before any scope.
- A permission belongs to an API, and a client holds none of its own. Scope is narrowed at
  issuance (the API's permissions, then the application's user grant on a `granted` API and the
  person's roles, or the machine's grant) and re-checked at redemption.
- A client grant and a user grant are never read for each other: every grant read names its
  subject type.
- A token names an organisation only for one of its members, asked again at every issuance (a refresh
  included), introspection and userinfo; `org_id` and `org_name` are no custom claim's. No token for a
  system API is for an organisation (refused at the request and again at issuance): a role given within
  one never counts towards the tenant's own APIs.
- A TOTP code is spent with its time step.
- Tokens are signed and verified through the JWKS; retired keys stay published until every token
  they signed has expired.
- Every token this server signs is explicitly typed (RFC 8725 §3.11): `JWT` for an ID token,
  `logout+jwt`, `at+jwt`. `SignatureVerifier` takes the type it accepts, so one kind is never
  taken for another (a JWT access token is no `id_token_hint`).
- Passwords and client secrets are PBKDF2-HMAC-SHA-256 hashes, for FIPS 140 (NIST SP 800-132):
  600,000 iterations, a 16-byte random salt each, a 32-byte key, derived through OpenSSL
  (`openssl_pbkdf2()`, so its FIPS provider when the system runs in FIPS mode, never PHP's own
  `hash_pbkdf2()`), stored as a PHC string (`$pbkdf2-sha256$i=…$salt$key`) and compared in
  constant time (`Pbkdf2PasswordHasher`). A secret is taken whole, up to 1,024 bytes, a bound on
  the work one request causes; there is no bcrypt left to verify. Codes and tokens are stored as
  SHA-256 digests, for indexed lookup.
- `prompt`, `max_age`, `request` and `request_uri` are one decision at the authorization
  endpoint (see the flow above). The one `request_uri` accepted is a pushed request's
  (RFC 9126): the URN `/oauth2/par` handed out, for the client that pushed it. It yields one
  code; a held request resumes pushed again, by reference, so its parameters never reach the
  address bar.
- Any repeated request parameter is refused.
- A signed request object counts whole or not at all: only its parameters are the request, it is
  verified only with the keys of the client it names, by an algorithm that key was made for, and a client
  required to sign is never served an unsigned request, a resumed one included.

**Browser**

- The sign-in pages share an origin with `/oauth2/authorize`; the session cookie has no
  `Domain`. No page runs script, except one that names its module (`HtmlPage::$script`, a file
  under `/auth/static`): that page alone allows `script-src 'self'`, with Trusted Types and no
  policy, so no inline script, no `eval`, no other origin, and no HTML written from a string. Data
  for the module travels in escaped `data-` attributes. The module decides nothing: the server
  builds every option and checks every answer. `Permissions-Policy` confines WebAuthn to this
  origin.
- **Passkeys**: the relying party id is the sign-in host, or a parent of it within the root
  domain, and the origin is matched exactly. A ceremony is single-use (`GETDEL`), short-lived,
  bound to its purpose and context (the account, or a login state's digest), and claimed before
  it is checked. Registration and signing in need user verification; a second factor needs only
  presence. `UsePasskey` is the one place a passkey answers a ceremony: found, verified, its
  counter grown, its use a conditional write. Adding, renaming or removing a passkey
  needs a sign-in within `CLAVIA_PASSKEY_REAUTH_WINDOW`; past it the person signs in again.
  Failures are one answer to the person; the log keeps the reason.
- A post-sign-in target never travels in a URL. It is held server-side behind an opaque handle,
  and whatever it resolves to is re-validated before becoming a `Location` (`LocalPath`, or for
  sign-out an https URL on an origin some client registered). Rejected, never repaired.
- No form says whether an address has an account: sign-in, sign-up into a pool requiring a
  verified address, and password reset answer alike. A link emailed to an address changes
  something only on the POST from the page it opens on, never on the GET a mail scanner makes.
- Every `/auth/*` state change is a POST with a CSRF token (double-submit, per browser). Sign-out,
  the theme toggle and the language switcher carry none, since a `SameSite=Lax` cookie never rides a
  cross-site POST; tenants share a site, so they also take **a form of this origin only**
  (`SameOriginForm`, #480): `Sec-Fetch-Site: same-origin`, or with no Fetch Metadata an `Origin` equal
  to the tenant's sign-in origin; anything else is `403` and changes nothing. **The one other
  `/auth/*` POST without a token is the SAML assertion consumer service** (`POST
  /auth/saml/{connection}/acs`): it comes from the identity provider's page, and it changes nothing
  but a one-minute handle; every check runs on the GET it is turned into.
- **The auth pages' CSP is built per page.** Chromium applies `form-action` to a form's whole
  redirect chain, and a successful sign-in ends at the client's `redirect_uri`. A page tied to an
  authorization request therefore lists that client's redirect origins next to `'self'`.
- An identity from another provider is `(connection, subject)`; only a *verified* address links
  to an existing account; `state` is paired with a cookie; provider errors are never echoed.
- Every URL fetched on an operator's say-so (OIDC discovery and endpoints, back-channel logout
  URIs, webhook endpoints), and the breached-password service, goes through `OutboundUrlPolicy`: https only, never a non-global address (as written or as
  resolved), checked at registration and again at send time, connecting to the addresses checked
  (`PinCheckedAddresses`). `CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES` waives this in development.
- Caddy sets `Cache-Control: no-store` on `auth.*` except discovery, the JWKS and static files,
  whose caching the application owns.

**Tenants** (`docs/design/multi-tenancy.md` §7; the CSRF-less forms are under *Browser*)

- **No tenant from an unknown host.** A host selects a tenant only by exact equality with a host Clavia
  derives; anything else is `404` before routing, and nothing Clavia writes is built from the header.
- **No query outside a scope.** Outside `TenantScope::within()`, `current()` throws and `clavia.tenant_id` is
  unset: every policy matches nothing, so a read finds no row and an insert fails.
- **No row of another tenant.** Each repository names its tenant, and each table's policy filters again; the
  application's role can bypass neither (`RowSecurityBypassed` at its first statement).
- **No reference across tenants.** Every foreign key between tenant tables leads with `tenant_id`.
- **No oracle across tenants.** Every unique constraint leads with `tenant_id`, Redis keys of tenant state with
  the tenant id; no answer names another tenant.
- **No token across tenants.** A tenant's tokens are its rows, its JWTs carry its `iss` and are signed with its
  keys, published at its JWKS alone; its Management API's audience names its management host. Introspection,
  revocation, userinfo, the Management API, SCIM and the Authorization API find nothing of another tenant's.
- **A passkey belongs to its tenant's host**: a tenant's relying party id is its sign-in host. A
  `CLAVIA_WEBAUTHN_RP_ID` at the root stays the system tenant's, and `Settings::warnings()` says every tenant's
  host is under it.
- **The system tenant manages tenants, never their content**: its tokens reach nothing of another tenant's, and
  the tenants' scopes exist on its Management API alone.
- **Work after the response and in workers is scoped**: a deferred task runs in its tenant, a worker enters
  each tenant's scope before touching its rows.
- **A certificate only for a tenant's host**: Caddy asks `/tls/ask` before one on demand.
- **A custom domain serves only once proven, and one tenant**: its `TXT` record found, and its name verified for no
  other tenant; it stops when the record stays missing a week, and with `CLAVIA_CUSTOM_DOMAINS` off no host outside the
  root names a tenant. What one host issues is used at that host alone.
- **Secrets stay once**: a bootstrap client's secret is returned once and stored as its hash.

## Conventions

### PHP

- `declare(strict_types=1)` everywhere; PSR-12 at 120 columns; Psalm level 1 clean.
- **Value objects** are built by named constructors (`fromString`, `of`, `generate`) that throw
  `InvalidValue`; the real constructor is private. Prefer `readonly` classes, and `clone with`
  for a changed copy. Enums for closed sets (`GrantType`, `ErrorCode`, `ConnectionStrategy`).
- **Identifiers** are typed: UUID v4 value objects extending `UuidId`, never equal across kinds.
  `ClientId` is 1–64 visible ASCII characters without a colon (HTTP Basic cannot carry one).
- **Regular expressions** that anchor use the `D` modifier: without it, `$` accepts a trailing
  newline.
- **Never read a value back from an array key**: PHP turns `'10'` into `10`. Keys are for
  lookup.
- **Use PHP 8.5 on purpose**: `Uri\Rfc3986\Uri` for URIs that must compare exactly (never
  `parse_url`), `#[\NoDiscard]` on results that must be checked (verification, spending), the
  pipe operator where it clarifies a chain.
- Document every public class, and every non-obvious decision with the RFC section it follows.

### Use cases

- **An invokable class named for what it does** (`Authorize`, `RotateClientSecret`), taking a
  request object or value objects, returning a result object.
- **Expected outcomes are return values**, typically a union of result classes
  (`SignedIn | CredentialsRejected | SecondFactorRequired`). Exceptions are for the
  exceptional, and for protocol errors the specification answers with an error document
  (`OAuth2Error`, `BearerTokenError`).
- **A secret handed out is returned once** by the use case and stored only as its digest.
- **Development-only code checks for itself** (`DevelopmentAutoLogin`, `SeedDevelopmentData`
  receive `isDevelopment` and throw outside it), on top of the settings that forbid the
  combination.

### Persistence

- **One door to PostgreSQL**: `Adapter\Secondary\Persistence\PhpDb\Database`, the application's
  (`Database::application()`, in the tenant scope, as a role the policies bind; see [Tenants](#tenants)) or
  the migrations' (`Database::owner()`). SQL written out,
  named parameters, plain rows back (`fetchAll`, `fetchOne`, `fetchValue`, `execute`, which
  returns the affected-row count: the answer to "did my conditional `UPDATE` win?"). The query
  builder (`Database::adapter()`) is for dynamic filters only. Generated keys come from
  `INSERT … RETURNING`.
- **Transactions**: `transactional()` nests by joining the outer one; any exception rolls all of
  it back; there are no savepoints, and a database error cannot be caught to carry on (PostgreSQL
  refuses everything after a failed statement). Isolation is READ COMMITTED: exactly-once rests on
  row locks or conditional writes.
- **A unique constraint is the arbiter of uniqueness.** A repository turns SQLSTATE 23505 on the
  named constraint into `AlreadyExists`; nobody checks first and inserts second. Every one leads with
  `tenant_id` (see [Tenants](#tenants)): uniqueness is the tenant's, and so is every statement (`:tenant`).
- **Repositories return copies**: a change exists only once saved. In-memory doubles clone on the
  way in and out.
- **A change saved whole is made on the aggregate as it is then.** A use case that reads an aggregate,
  changes it and saves it reads it with its repository's `lockForChange()` (`FOR UPDATE`, refused
  outside a transaction) in the transaction that saves it, so another request's change waits and is
  never written over from an older copy (#451, #461, #464: webhooks, users, clients, connections,
  APIs, roles, SCIM groups). Where slow work (an outbound fetch, a store in OpenFGA) must come
  first, it runs with no row locked, and the use case checks under the lock that what it read has
  not moved, and answers a conflict it documents (`409`) if it has (`UpdateClient` and
  `UpdateConnection` compare the whole aggregate, #468); SCIM checks the version (`412`). **A limit counted before an
  insert or a delete** is counted under the same kind of hold (#467): a passkey limit or the last
  way in under the account's lock, the twenty webhooks under `WebhookEndpointRepository::holdTheSet()`
  (a transaction-level advisory lock: row locks miss the row the other registration inserts).
- **Links are foreign keys**, cascading where the domain says so. A permission is a row a role
  references, so `PhpDbResourceServerRepository` reconciles permission rows instead of replacing
  them; the doubles apply the same cascades.
- **Columns**: only what the code reads. Lists are `jsonb`; instants are `timestamptz`, written
  and read through `Timestamp` (UTC, microseconds).
- **Migrations** are `migrations/NNNN_name.sql`: forward only, one transaction each, immutable once
  applied (checksummed), linear. No `CREATE INDEX CONCURRENTLY` (it cannot run in a transaction).
  A migration ships with the code that needs it.
- **Secrets that must be read back** go through `SecretCipher` with a row-specific context (`kid`,
  `user:42:totp`). The format is `base64(nonce ‖ ciphertext ‖ tag)`, pinned by a known-answer
  test.

### Redis

Keys are built by `Redis\Keys`, an object following the tenant scope: a tenant's state is
`<prefix>:<tenant id>:<identifier>` (`forSecret()` digests anything a browser could present: session ids,
handles, device codes; `forIdentifier()` is for user ids and `sid`s), so it is found in its tenant alone, and
no key is built outside a scope. What is the instance's is named so (`Keys::instanceWide()`,
`instanceWideIdentifier()`), one store at a time: the counters per client address, DPoP's nonces and replay
cache, the caches of a provider's or an issuer's keys, the metrics. A counter's subject says which it is
(`AttemptSubject::inTenant()`, or `perAddress()` with one of `AddressCounter`'s cases, which
`AddressCounterTest` lists).
A handle is claimed with `GETDEL`, so it works once. A handle that is unknown, spent, expired,
someone else's or names something deleted gives the same "expired" page.

### HTTP adapters

- **Status codes and methods are named**: `Fig\Http\Message\StatusCodeInterface::STATUS_NOT_FOUND`,
  never `404`, and `RequestMethodInterface::METHOD_POST`, never `'POST'`, in the adapters, the routes
  and the tests alike. The domain and the application import no vendor: they hold no status, and the
  one method they name (a DPoP proof's `htm` at the token and PAR endpoints) stays a literal.
- **Parameters** are read with `RequestParameterReader`, never `getQueryParams()` or
  `getParsedBody()`, which keep the last of repeated values and rewrite names.
- **Cookies** are read from the `Cookie` header (`RequestCookies`, every value kept) and written
  through `SetCookie` (`HttpOnly; SameSite=Lax`, never a `Domain`, name and value validated).
  `AuthCookies` owns each cookie's name, path and lifetime, so a cookie is deleted with the path
  it was set with.
- **OAuth responses** go through `OAuth2Responder` (Diactoros `JsonResponse` on a PSR-17 factory).
  Token-endpoint errors are 400, or 401 with `WWW-Authenticate` for `invalid_client`. An
  authorization-endpoint error that cannot be redirected is a plain 400, never a challenge.
- **Protected resources** read tokens with `AccessTokenCredentials` and refuse with
  `BearerChallenger` (RFC 6750 status, challenge and error document; never cacheable).
- **Pages** are server-rendered laminas-view templates (`templates/`), with no script but a page's
  own module where it needs one (`public/auth/static/passkeys.js` and `recovery-codes.js`, which puts
  the codes shown once on the clipboard or in a file: no build step, no dependency). A
  handler builds an `HtmlPage` view model; templates print and loop; a repeated block becomes a
  partial (`layout::page`, `auth::login`, `error::page`, `partial::field`, `partial::notice` for a warning
  read before deciding (`kind: info` for the neutral Notice: what to do when the page cannot help, a
  reset's sign-out everywhere), `partial::scopes` for what a consent or a
  device asks, `partial::recovery-codes` for the codes shown once, `partial::icon` for a sign beside a
  button's words, drawn inline with presentation attributes only). `PageRenderer` adds
  the layout and the headers every page carries (`no-store`, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: same-origin`, `Permissions-Policy`, the per-page CSP); `AuthPageResponder` adds
  the CSRF token. The layout's footer names the sign-in host (the tenant's `TenantHosts::$authHost`, never the request's
  `Host`, #425).
  One stylesheet (`public/auth/static/auth.css`), light and dark through custom properties; the
  theme toggle is a POST setting a cookie. Static files are named with a digest of their content
  (`StaticAssets`, `auth.css?v=…`), so new markup never meets a stylesheet cached before it. The design
  system's typefaces, Inter and JetBrains Mono, are served beside it (`public/auth/static/fonts/`, the
  dashboard's subsets, each with its SIL OFL text; Caddy revalidates them like every static file), so the
  pages' policy names `font-src 'self'` and nothing wider (#408); `StylesheetFilesTest` keeps every file the
  stylesheet names shipped.
- **Branding per application** (#25): a page serving an authorization request wears its application's
  look, found as its language is (`HeldRequests`, then `BrandingChoice`; on the passwordless code page and the
  page a link opens on, the challenge's own application and login state, `PasswordlessPages::heldChallenge()`,
  #438): its name above the heading,
  its logo for this server's, and its colour, through two files of the sign-in origin,
  `GET /auth/branding/{client_id}/logo` (`nosniff`, a policy allowing nothing) and `…/style.css` (four
  custom properties: the button's colours, and `--accent-link`, the links' and the "on" status's colour per
  scheme, the accent only where it reaches 4.5:1 on that scheme's card, `AccentColor::linkColor()`, #414),
  each named by a version. A page may name it in its heading
  (`HtmlPage::$brandedHeading`, the login page's "Sign in to {application}", #409, the consent screen's
  "Allow {application} to access your account?", #412, a required passkey's "{application} needs a
  passkey", #411), only when it wears its look and the application
  has a name, so an unvetted application is never named from its look; its name is then not repeated
  above. The pages' policy is unchanged: no inline style, no image
  from anywhere else. Operators set them (`accent_color`, `PUT|DELETE /api/v1/clients/{id}/logo`,
  `update:clients`); dynamic registration never does. Under it, the tenant's look (#515, see
  [Tenants](#tenants)): its stylesheet linked first, so an application's colours win, its logo and name where the
  application sets none. A branding stylesheet points the links at the worked-out colour itself
  (`--link: var(--accent-link)`).
- **Words come from the catalogue** (`translations/*.arb`, docs/design/translated-sign-in-pages.md):
  `$this->t('login.submit')` in a template, `$this->emphasised('key', $values, 'email')` for a sentence
  with a value in bold (or several: `…, 'code', 'email')`), `Message::of('key', $values)` in a page class (an `HtmlPage`'s title, heading,
  error, or a variable: they take a `Message`, never text), worded by `PageRenderer` in the page's language
  (`LanguageChoice`: the person's choice, `clavia_language`, set by the footer's switcher, `POST
  /auth/language`, `Path=/` so the pages outside `/auth` follow it; then the held request's `ui_locales`;
  then `Accept-Language`; each among `CLAVIA_LANGUAGES`,
  else `CLAVIA_DEFAULT_LANGUAGE`; `UiLocales`, recorded on the `LoginState`, `PendingConsent` or
  `MfaChallenge` that holds the request, pushed or not, and read back by `HeldRequests` from the page's
  `state` or the `clavia_mfa` cookie; a malformed tag is dropped, never refused), which
  `<html lang>` and `Content-Language` state. Messages are ICU MessageFormat, read through the
  `Messages` port (`IcuMessages`); a value is an argument, never part of a pattern, and a message holds
  no markup. `CatalogueTest` keeps every translation complete and every key used. The standard OpenID
  Connect scopes are worded by the page (`ScopeWording`); an API's permissions keep their operator's
  words. `AuthPagesEscapingTest` renders every page in every language.
- **Every printed value is escaped** with `escapeHtml()` or `escapeHtmlAttr()`: laminas-view does
  not escape on its own. `AuthPagesEscapingTest` renders every page with hostile values; a new
  page or variable gets a case there.
- **Errors are a page for a person and data for a program.** `ClientPreference::prefersHtml()`
  decides from `Accept` (HTML only when `text/html` weighs at least as much as JSON; `*/*` alone
  is a program). `ErrorResponder` sends the same status either way. Error text never comes from
  the request, an error page links nowhere onwards and sets no cookie. Its one decision is in words, never
  a button: a refused authorization says what to do in a notice, then sets the developers' detail apart
  (`code: description`, `lang="en"`); a failure of this server gives the reference it was logged under,
  as the log has it. Endpoints whose format a
  specification fixes (token, introspection, revocation, userinfo) always answer JSON.
- **The QR code** for TOTP enrolment is drawn by the HTTP adapter (`QrCodeSvg`), sanitised for the
  page's CSP; the provisioning URI never appears in the markup. It is dark on light in every colour scheme, on a
  ground and quiet zone of its own, and hidden from assistive technology: the page names it, from the catalogue
  (`mfa.set_up.qr_label`, #434).

### Outbound HTTP

PSR-18 is the port: adapters receive `Psr\Http\Client\ClientInterface` and PSR-17 factories,
never a concrete client. The composition root builds Guzzle (`HttpClientFactory`: 5 s to connect,
10 s in all, no redirects followed, no exception on a status). Its transport is **cURL, named**
(`HttpClientFactory::pinnedOptions()`, the webhook sender's too), because pinning (`CURLOPT_RESOLVE`) is
cURL's: **never `stream`**, which Guzzle serves with its PHP-stream handler, which cannot pin and refuses the
pinning outright (`OutboundTransportTest`). A transfer is aborted past `MAX_DOWNLOAD_BYTES` (1 MiB, the
`progress` option), never decompressed (`decode_content` off: the bound counts wire bytes), and each caller reads its own bound through `BoundedBody` (#390), a declared
`Content-Length` over it refused unread: SAML metadata 1 MiB, a provider's answers and discovery 256 KiB
(`ProviderHttp::MAX_BYTES`), a client's key set 64 KiB. Tests use `Fake\FakeHttpClient`,
so the suite never reaches a real provider. Providers' failures are logged by endpoint and
status, never by body.

## Testing

Three suites, three base classes, all under `test/`:

| Suite | Base | Scope |
|---|---|---|
| `Unit` | PHPUnit `TestCase` | No I/O: domain rules, use cases with doubles, pure adapters (crypto, OpenAPI), architecture tests |
| `Integration` | `IntegrationTestCase` | One adapter against real PostgreSQL or Redis, with a scratch schema per test for tables of its own; `OpenFgaDecisionEngine` against a real OpenFGA (`CLAVIA_TEST_FGA_URL`, skipped without it), in stores each test makes and deletes |
| `Acceptance` | `AcceptanceTestCase` | The whole application in-process: the real container, pipeline and routes |

- **Doubles and contracts**: every port has a double in `test/Support/Fake`. Where behaviour is
  shared, an abstract `test/Support/Contract/XContract` runs against both the double and the real
  adapter, so a double that drifts fails its own test.
- **Isolation**: integration and acceptance tests wipe every table and Redis database 1 before
  each test. `TestEnvironment` refuses a database whose name does not end in `_test`, and Redis
  database 0. Settings come from `TestEnvironment::variables()`, never the machine's `.env`.
- **The suite runs as the application's role** (#481): `CLAVIA_TEST_DATABASE_URL` is the test database's
  owner, with which `TestStorage` creates `clavia_test_app`, migrates (granting it), empties the tables and
  makes scratch schemas (`TestStorage::owner()`); the application under test and `TestStorage::database()`
  connect as `clavia_test_app`, the latter following `TestStorage::scope()`. Each integration and acceptance
  test, its set-up and tear-down included, runs in the system tenant's scope, as a console command does
  (`HeldScope`: `TestStorage::scope()`'s and the application's own, held open from `setUp()` to `tearDown()`);
  a request enters its host's tenant from there, and `inSystemTenant()` names it where a container is booted
  again. Doubles keep each tenant's rows apart (`TenantPartitioned`, `inScopeOf()`; without a scope, every row
  is the system tenant's).
- **Acceptance harness**: `get()`/`post()`, a cookie jar, `freezeClock()` (call it before the
  first request when a test moves time), deferred tasks run after each request, an active signing
  key installed before every test, a `RecordingLogger`. PHPUnit lowers `error_reporting`; the base
  class restores `E_ALL`.
- **Fixtures**: `OAuth2Fixtures` (users, clients, PKCE pairs, whole flows), `LoginFixtures`,
  `OidcFixtures` (`completeFlow`, `verifiedIdToken` checked against the JWKS fetched over HTTP),
  `MachineFixtures`, `ManagementFixtures` (`adminToken()`, `api()`, with every response checked
  against the OpenAPI document), `TestSigningKeys`, `Clients`, `Audits`, `BackChannelLogouts`.
- **The authorization server's document** (`docs/openapi/authorization-server.yaml`, #93): every
  acceptance request to `auth.*` that matches one of its operations has its response checked against
  it (`AuthorizationServerContract`, from `request()`); `AuthorizationServerCoverageTest` keeps its
  operations and the routes the same set. It describes, never gates: requests are not checked.
- **End to end** (`test/e2e/`, `make e2e-up`, then `composer e2e`): Behat scenarios in Gherkin (`test/e2e/features/`, contexts in `test/e2e/Context/`, configured by `behat.php`) over HTTPS from outside, against the production topology (Caddy with the production Caddyfile, PHP-FPM, PostgreSQL, Redis, OpenFGA with its own PostgreSQL (`CLAVIA_FGA_URL` set, so fine-grained authorization is on and `up.sh` registers the Authorization API), and Mailpit as the SMTP server; with `CLAVIA_E2E_DASHBOARD=1`, the dashboard too, from `ghcr.io/clavia-auth/clavia-dashboard:edge` or the image `CLAVIA_E2E_DASHBOARD_IMAGE` names, for the dashboard's own Playwright suite; `CLAVIA_E2E_RECEIVER=1` adds a webhook receiver (`test/e2e/receiver.mjs`): Clavia delivers to `https://receiver.clavia.test/...` inside the stack, with the stack's certificate, and a suite reads what arrived at `http://127.0.0.1:8026/deliveries`. The stack's scheduler (`test/e2e/scheduler.sh`) runs `jobs:run` and `webhooks:deliver` every two seconds, not every minute, so a delivery does not make a scenario wait. `CLAVIA_E2E_IMAGE=<image>` runs a Clavia image as it is instead of building this checkout's, as the dashboard's workflow does with `ghcr.io/clavia-auth/clavia:edge`) built from the checkout on `127.0.0.1` ports 80 and 443, with a `mkcert` certificate for `*.clavia.test`. `up.sh` starts and seeds it, `verify.sh` checks it answers, `down.sh` forgets it; the `End to end` workflow runs the same. Each scenario makes its own people and applications through the Management API, under names no other scenario uses, and the stack is never wiped. The stack's failure throttle (20 per 5 minutes per address) is shared by the whole run: a scenario that provokes refusals spends from it, and `redis-cli flushall` in the stack's Redis resets it. `CLAVIA_E2E_ADDRESS` and `CLAVIA_E2E_HTTPS_PORT` say where Caddy is reached when it is not `127.0.0.1:443`, and `CLAVIA_E2E_MAIL_PORT` where Mailpit's API is (8025); a scenario reads the mail it provoked from there (`MailContext`), by recipient. Clavia in the stack can call the stack's own names (the dashboard's back-channel logout URI, a webhook): its container is on the `edge` network where Caddy answers to them, trusts the stack's CA (`test/e2e/php.ini`), and `CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES` is on, which development mode allows; production refuses private addresses. The stack raises the account-mail and sign-up send limits (`e2e.env`), which the acceptance suite tests, so the run does not spend a budget it shares. The design is `docs/design/end-to-end-scenarios.md`; its slices add the scenarios. `seed-dev` makes the tenant `acme` there, served at `auth.acme.clavia.test` and `management.acme.clavia.test`; `up.sh` keeps its bootstrap client, printed once, in `.work/tenants.txt` (`Stack::tenantCredentials()`), and `tenants.feature` (`TenantsContext`) signs the same address in to each tenant and crosses nothing: tokens, keys, sessions, passwords, Management API tokens.
- **Use cases** take `new InMemoryDomainEvents()` and assert on `ofType()`.
- **Conformance**: the OpenID Foundation suite passes the Config OP plan and the Basic OP plan but
  for two deliberate failures: a code flow without a nonce or PKCE, which OAuth 2.1 forbids, and a request
  for the advertised MFA level by an account with no second factor, sent to enrol. It runs nightly
  (`conformance.yml`, `conformance/run.sh`) against the end-to-end stack, and any module whose outcome
  differs from `conformance/baseline.json`, either way, fails the run and opens or updates one issue
  labelled `conformance`. Both plans run twice, against the system tenant and against `acme`
  (`auth.acme.clavia.test`, `provision.py --alias clavia-acme`), and both are held to the same baseline: a tenant
  is an OpenID provider like any other. `conformance/README.md` explains the results and how to run it.

Tests state behaviour from the specifications, and name the RFC section where it matters.

## Recipes

- **A setting**: a constructor parameter of `Configuration\Settings`, with a default, a doc
  comment saying why it exists, a `#[Range]` for a number, and a test. Nothing else needs editing.
- **A console command**: a `symfony/console` command in `Adapter\Primary\Cli`, a factory in
  `Bootstrap\Container`, one line in `ConfigProvider::CONSOLE_COMMANDS`.
- **A port and its adapter**: the interface in the domain (a repository) or `Application\Port`;
  the double in `test/Support/Fake`; a contract in `test/Support/Contract` run by both the
  double's test and the adapter's integration test; a factory; the alias in `ConfigProvider`.
- **A table**: a new migration file, the repository through `Database`, an integration test.
- **A grant**: a class implementing `Token\Grant`, registered in `IssueTokenFactory`; discovery
  picks it up.
- **An endpoint**: a route in `config/routes.php` (with the methods it answers), a handler that
  translates, one use case. Under `/access/v1`, describe it in `docs/openapi/authorization-api.yaml`
  first: `AuthorizationApiCoverageTest` fails until it is. If it is advertised, add it to `ProviderMetadata`; `OidcTest` fetches
  it. On `auth.*` under `/oauth2`, `/oidc` or `/.well-known`, describe it in
  `docs/openapi/authorization-server.yaml`: `AuthorizationServerCoverageTest` fails until it is.
- **A Management API operation**: the path in `docs/openapi/management-api.yaml` (a short
  `summary`, examples of its body and its success), a route behind `ManagementApiMiddleware`, a
  handler, a use case. `ManagementApiTest` fails if the routes and the
  document disagree; `ManagementContractTest` if the document's scopes differ from
  `ManagementPermission::cases()`. The dashboard regenerates its types from the document.
- **A domain event**: a readonly class in the context's `Event` namespace, dispatched by the use
  case, recorded by one trail. `AuditTrailsTest` fails until it is.
- **A page**: a template in `templates/auth`, an `HtmlPage` built by the handler, an
  `AuthPagesEscapingTest` case.
- **A vendor library**: its namespace in deptrac's Vendor layer; reachable from adapters only.

## Definition of done

1. The behaviour is covered by acceptance tests; domain rules by unit tests with no adapter.
2. Each new port has a double and a contract test, and each new adapter passes it.
3. `composer check` is green: PHPCS, Psalm level 1, deptrac, PHPUnit.
4. Public classes and every non-obvious decision are documented, with the RFC section cited.
5. A change to the Management API is in the OpenAPI document, and in the guide that describes it
   (`docs/guides`); a change to discovery is in `ProviderMetadata`.
6. This file is updated when a rule, a flow or the architecture changes.

## Known issues and decisions

- **The database library is pinned, with a workaround.** At the pinned commit,
  `php-db/phpdb-pgsql` runs `SELECT LASTVAL()` after every statement. In a session that has not
  used a sequence, that query fails; the library swallows the exception, but PostgreSQL has
  already aborted the transaction, so its writes are silently discarded and `COMMIT` becomes a
  `ROLLBACK`. `PostgresConnection` overrides the lookup;
  `DatabaseTest::testReadingInsideATransactionDoesNotDiscardItsWrites` fails without it. The
  library is pre-1.0; persistence is behind ports, so a break touches
  `Adapter/Secondary/Persistence/PhpDb` alone.
- **Own OAuth 2.1 / OIDC engine.** The protocol is implemented from the RFCs in the domain and
  application layers; there is no external OAuth server library.
- **PHP-FPM behind Caddy**, share-nothing: no worker mode, no long-lived state in PHP. Work after
  the response runs through `DeferredTasks` after `fastcgi_finish_request()`; a queue adapter can
  replace it behind the same port.
- **Mail** goes through Symfony Mailer's ESMTP transport (`smtp`, STARTTLS required unless turned
  off, SMTPS on 465), plus `console` (development) and `none`. No queue: a sign-in email is sent
  while the person waits. The application holds no mail's words (#184): `AccountMail` and
  `SignInMail` build an `OutgoingMail` of a `MailContent` (which mail, its values, a lifetime) and a
  `Language`; `RenderedMailer`, the `Mailer`, words it from the catalogue (`mail.*`, durations by
  plural rules) and hands a `RenderedMail` to the backend, the mail adapter's own `MailTransport`. A
  mail is in the page's language when a person caused it (`AuthPageResponder::language()`), in the
  account's profile `locale` when an operator did, else the default; the outbox keeps it as sent.
- **Libraries**: Mezzio (PSR-7/11/15, laminas-servicemanager, FastRoute) as the HTTP adapter;
  laminas-view for pages; symfony/console; Guzzle as the PSR-18 client; `web-token/jwt-library`
  for verification only; `web-auth/webauthn-lib` behind `PasskeyVerifier` (one adapter,
  `WebAuthn\WebAuthnLibPasskeyVerifier`); `simplesamlphp/saml2` and `xml-security` behind
  `Saml\SamlServiceProvider` (`Saml\SimpleSamlServiceProvider`; RSA signatures only, its plugin
  denied, `bcmath` in the image; `docs/design/saml-connections.md` §11); `sabberworm/php-css-parser` behind `StylesheetParser` (strict);
  `bacon/bacon-qr-code`;
  monolog. No Twig, no front-end framework.
- **The passkey verifier has no double that runs its contract.** `PasskeyVerifierContract` feeds
  it genuine responses from `test/Support/SoftwareAuthenticator` (real EdDSA, ES256 and RS256 keys,
  real CBOR), which a double could only pass by being the adapter again. Use cases are tested with
  `FakePasskeyVerifier`, which answers what it is told; the exception to rule 9 is this port,
  the stylesheet parser's (`StylesheetParser`: the policy judges what the parser reads, so its tests run the adapter,
  which is pure, `SetCustomCssTest`) and the SAML service provider's: `SamlServiceProviderContract` signs genuine responses with
  `test/Support/Saml/TestIdentityProvider` (real RSA keys, attacks included), and use cases take
  `FakeSamlServiceProvider`.
- **The dashboard** is the Next.js application of the
  [clavia-dashboard](https://github.com/clavia-auth/clavia-dashboard) repository: a confidential
  client (a backend for frontend) that knows this server only by the OpenAPI document and
  discovery, and calls `auth.*` from its own server, never from a browser. `seed-dev` registers
  it with fixed development credentials and back-channel logout (`sid` required), and prints its
  settings. Caddy forwards `/dashboard` to `CLAVIA_DASHBOARD_UPSTREAM` (its dev server on the host,
  port 3000, by default).
- **The SDKs** are the client side, in repositories of their own, designed in `docs/design/sdks.md`:
  [clavia-js-core](https://github.com/clavia-auth/clavia-js-core) (`@clavia-auth/core`: sign-in for a backend,
  access-token checks for an API, the Management API client), [clavia-js-next](https://github.com/clavia-auth/clavia-js-next)
  (`@clavia-auth/next`), [clavia-js-effect](https://github.com/clavia-auth/clavia-js-effect) (`@clavia-auth/effect`)
  and [clavia-php](https://github.com/clavia-auth/clavia-php) (`clavia-auth/clavia-php`). They know this server by
  its discovery document and OpenAPI documents only, and test against `test/e2e`'s stack; a need one of them finds
  is an issue here, not a workaround there.
- **Multi-tenancy** ([Tenants](#tenants), 0.17): a tenant per host, isolated by row-level security and by
  every adapter naming its tenant, the system tenant managing the others. The infrastructure labels (`auth`,
  `management`, `www`…) are reserved slugs, and a new tenant's hosts are a database row, not a redeploy (with
  Caddy at the edge; behind an Ingress, its entry). Organisations, tenant branding, custom domains and KMS keys
  for other tenants are part 2 (`docs/design/multi-tenancy-organisations.md`).
