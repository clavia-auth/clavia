# Design: multi-tenancy, part 1, tenants

**Status:** agreed · **Date:** 2026-12-15 · **Issue:** clavia-auth/clavia#27

This document builds the tenancy foundation (milestone 0.17). Organisations, tenant branding, custom
CSS, custom domains and KMS keys for tenants other than the system one follow in
[part 2](multi-tenancy-organisations.md), which builds on the rules set here. Both come from the
maintainer's architecture decision record of 2026-12-13 (*Multi-tenancy et organisations*), whose
open questions §2 settles.

## 1. Summary

One Clavia instance serves several **tenants**. A tenant is a strong isolation boundary: it owns its
people, applications, APIs, connections, roles, keys, audit trail, webhooks and fine-grained
authorization stores, and nothing of one tenant is visible from another, not even whether an
address has an account there. Each tenant is its own OpenID provider: its own hosts, its own issuer,
its own JWKS and discovery documents, its own Management API.

Today's deployment becomes the **system tenant**, on the hosts it has now, its issuer unchanged byte for
byte, so no relying party notices the upgrade. The system tenant's Management API also creates and
deletes the other tenants.

### Goals

- A tenant is addressed by host: `auth.{tenant}.{root}` and `management.{tenant}.{root}`.
- Isolation is enforced twice: by repositories that only ever work inside one tenant, and by
  PostgreSQL row-level security behind them, under a database role that cannot bypass it.
- Every surface (OAuth 2.1, OpenID Connect, the sign-in pages, the Management API, SCIM, the
  Authorization API) works for each tenant as it works today for the one.
- An instance with no tenant but the system one behaves exactly as 0.16 did, the conformance
  baseline included.

### Not in scope

- Organisations, tenant and organisation branding, custom CSS, custom domains, KMS keys for tenants
  other than the system one: [part 2](multi-tenancy-organisations.md).
- Physical isolation (a schema or a database per tenant). Row-level security on a `tenant_id`
  carried by every row keeps it possible later.
- Settings per tenant: every `CLAVIA_*` setting stays instance-wide in this milestone.
- Suspending a tenant, quotas per tenant, a `tenant` label on metrics.
- Signing in once across tenants. An account belongs to one tenant; single sign-on across tenants
  would be federation between two providers, never a looser model.

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Addressing | A host per tenant: `auth.{slug}.{root}`, `management.{slug}.{root}`. The system tenant keeps `auth.{root}` and `management.{root}` | The origin is Clavia's security boundary: the session cookie is host-only, the CSP is per page, a passkey's RP ID is a host (WebAuthn L3 §5.1.3, §13.4.9). A path (`/t/{slug}`) would share one origin between tenants: cookies separated only by `Path`, which is no boundary (RFC 6265 §8.6), every tenant's passkeys in one RP ID's autofill, and one tenant's custom CSS (part 2) on another's origin |
| The system tenant's issuer | Unchanged: `CLAVIA_ISSUER_URL`, or `https://auth.{root}` | The issuer must be identical to what relying parties hold (OIDC Discovery §4.3, RFC 8414 §3.3); `/t/default` would break every one of them |
| A tenant's issuer | `{scheme}://auth.{slug}.{root}{:port}`, scheme and port those of the system issuer | Derived, never typed: one rule, and development's port carries over |
| The slug | A DNS label: 3 to 40 of `a-z`, `0-9`, `-`, not starting or ending with `-`, never `xn--`, never reserved (`auth`, `management`, `www`, `api`, `admin`, `system`, `default`, `static`, `mail`, `mta-sts`, `autoconfig`, `autodiscover`). **Never changed** | It is in the issuer: renaming it would be a new provider. No IDN, so no homograph of another tenant. The reserved labels keep infrastructure names free (CLAUDE.md, "Not built") |
| Resolving the tenant | The request's host is compared, as an exact string, with the hosts Clavia derives from its tenants; an unknown host is `404` before routing. Nothing is built from the header's text | The rule "the host never comes from a header" becomes: the header only *selects* among hosts Clavia already knows; every URL Clavia writes comes from the tenant's own record |
| Where the tenant lives in code | A scope: `Application\Tenancy\TenantScope::within(Tenant, callable)`, as `TransactionManager::transactional()` is a scope. The edge enters it; use cases, repositories and Redis stores read it | The issuer and the hosts are injected today as strings into about 45 factories (`Settings::issuer()` and its siblings). An explicit `Tenant` argument on every use case would change hundreds of signatures for no safety gained, since a use case never chooses its tenant. A scope keeps the domain untouched, and **fails closed**: outside one, `current()` throws and the database shows no rows |
| The domain | No aggregate carries a `TenantId`; only `Domain\Tenancy\Tenant` exists | A tenant is the world a use case runs in, not a property of a user or a client. A `TenantId` on forty aggregates would only make it possible to mix them |
| Isolation in PostgreSQL | Every table but `tenants` has `tenant_id`, row-level security enabled with one policy (`tenant_id = clavia_current_tenant()`, `USING` and `WITH CHECK`), and the column defaulting to the scope's tenant | Defence in depth: a query missing its tenant filter returns nothing instead of another tenant's rows. Alternative rejected: repository filters alone, where one forgotten `WHERE` is a leak nothing catches |
| Repositories | Also filter by `tenant_id` explicitly, from the scope | The second wall: a table whose policy was dropped, or a role that bypasses it, still leaks nothing |
| Uniqueness and references | Every unique constraint and index starts with `tenant_id`; every foreign key between tenant tables includes it | A constraint across tenants would answer "taken" for another tenant's address or client id: an oracle. A composite foreign key makes a reference across tenants impossible in the database itself |
| The database role | Two roles: the **owner** runs migrations and owns the tables; the **application** role is neither owner, superuser nor `BYPASSRLS`. Clavia refuses to work as a role that bypasses row security, in every environment | Owners, superusers and `BYPASSRLS` roles skip policies (PostgreSQL, *Row Security Policies*). Today's Compose connects as the image's superuser, so without this the policies would be decoration |
| Setting the tenant on the connection | `set_config('clavia.tenant_id', …)` before the first statement of a scope and whenever the scope changes, read by `clavia_current_tenant()` (null when unset, so nothing matches) | PHP-FPM opens one connection per request, never persistent, so a session setting cannot leak into another request; a worker that changes tenant changes the setting with it |
| Redis | Every key of tenant state starts with the tenant id (`Keys::forSecret()` and `forIdentifier()` read the scope). Counters per client address stay instance-wide | A session id or a handle is only found in its own tenant. An attacker's budget per address must not multiply with the number of tenants |
| OpenFGA | Unchanged in kind: a store per API, so per tenant; the store is named `clavia-<tenant id>-<rs id>` | The stores already belong to an API; the name only helps an operator reading OpenFGA |
| Signing, encryption and SAML keys | Per tenant, in their tables like everything else. The system tenant keeps the configured backend (`CLAVIA_SIGNING_BACKEND`, the `*_KEY_REF` settings); every other tenant uses the `postgres` backend | Key references for a remote backend are settings, one per instance; references per tenant need a table and an operator's checks, designed in part 2 |
| Client ids | Unique per tenant | Per instance would be an oracle (above); generated ids (`tpc_…`, random) never meet anyway |
| Managing tenants | The system tenant's Management API gains `create:tenants`, `read:tenants`, `update:tenants`, `delete:tenants`; only on the system tenant's host. The console has `tenants:*` | One plane and one kind of token, like Keycloak's master realm. Alternatives rejected: console only (no dashboard), a separate instance plane (a new kind of credential for little gain) |
| What the system tenant reaches | A tenant's lifecycle, never its content: no system token reads another tenant's people or clients | Isolation holds for the operator's own tokens too; a tenant's content is managed with that tenant's own Management API |
| Bootstrapping a tenant | Creation makes the default pool, the tenant's Management API (and Authorization API when `CLAVIA_FGA_URL` is set), its keys, and a **bootstrap machine client** granted the whole Management API, its secret returned once; optionally an administrator invited by mail | Without a client nobody could call the new tenant's Management API. The secret follows the rule of every secret handed out: once, stored as its digest |
| Deleting a tenant | `?confirm=delete`, one transaction from the system tenant's scope, every row going with the tenant (cascades); its OpenFGA stores deleted after the commit, best effort; its Redis keys left to expire, unreachable once its hosts stop resolving. The system tenant cannot be deleted | As an API's authorization store is deleted today. Scanning Redis by prefix would be slow and gains nothing |
| Workers and console | A console command runs in one tenant: the system one, or `--tenant=<slug>`. `jobs:run`, `webhooks:deliver`, `fga:sync`, `clients:purge-unused`, `audit:purge` without `--tenant` take each tenant in turn, entering its scope | Every row is behind a policy, so a worker must say whose rows it touches |
| Deferred tasks | `DeferredTasks::defer()` records the tenant in scope and runs the task in it after the response | The request's scope has ended by then; a back-channel logout must sign with its own tenant's key |
| Tenants share a site | Requests between tenants are cross-origin but **same-site** (they share `{root}`), so `SameSite=Lax` cookies ride a POST from one tenant's page to another's. The POSTs that carry no CSRF token (sign-out, the theme toggle, the language switcher) also require `Sec-Fetch-Site: same-origin` or an `Origin` equal to their own | Today they rely on "a `Lax` cookie never rides a cross-site POST", which holds between sites and no longer between tenants. Pages run no tenant script and no tenant HTML, so this is defence in depth, but it costs one header check |
| TLS at the edge | Caddy's on-demand TLS, asking Clavia whether a host is one of its tenants' before obtaining a certificate; `strict_sni_host` on | A wildcard `*.{root}` covers one label only, never `auth.{slug}.{root}`; the `ask` endpoint keeps anybody from making Caddy request certificates for names Clavia does not serve |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_DATABASE_URL` | assembled from `CLAVIA_POSTGRES_APP_USER`, `CLAVIA_POSTGRES_APP_PASSWORD` and the host parts | The **application** role. Refused, when the first connection opens, if it is a superuser, has `BYPASSRLS` or owns the tables |
| `CLAVIA_DATABASE_MIGRATION_URL` | assembled from `CLAVIA_POSTGRES_USER`, `CLAVIA_POSTGRES_PASSWORD` and the host parts | The owner, used by `db:migrate` and `db:status` only. `db:migrate` grants the application role what it needs (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, sequences, and the default privileges of tables to come) |
| `CLAVIA_POSTGRES_APP_USER` | `clavia_app` | The application role's name |
| `CLAVIA_POSTGRES_APP_PASSWORD` | `clavia_app` in development; required in production | Its password |

`CLAVIA_ISSUER_URL`, `CLAVIA_WEBAUTHN_RP_ID` and `CLAVIA_MANAGEMENT_API_IDENTIFIER` keep their meaning
and apply to the system tenant only. Every other tenant's values are derived (§2). Upgrading needs the
operator to create the application role before starting 0.17: `docs/PRODUCTION.md` gives the SQL, and
the changelog says so under *Upgrading*.

## 4. Model

### Domain: `Domain\Tenancy`

- **`Tenant`** (aggregate): `TenantId` (a `UuidId`; the system tenant's is fixed,
  `00000000-0000-4000-8000-000000000000`), `?TenantSlug` (null for the system tenant only),
  `TenantName` (a display name, 1 to 100 printable characters), `createdAt`.
  `Tenant::create(slug, name, clock, random)`, `restore()`, `isSystem()`, `identity()`.
- **`TenantIdentity`**: the id and the slug, the two things about a tenant that never change, and all
  a scope holds. `TenantIdentity::system()` needs no database: the system tenant's hosts are
  configuration, so a request to it costs no query.
- **`TenantSlug`**: the label rules of §2; `fromString()` throws `InvalidValue`.
- **`InstanceAddresses`**: the root domain and the system tenant's issuer, relying party id and
  Management API identifier, from the settings (`InstanceAddressesFactory`).
- **`TenantHosts`**: the value a tenant's surfaces are built from: the auth host, the management
  host, the issuer, the WebAuthn origin and RP ID, the Management and Authorization API audiences, the
  SCIM base URL. `TenantHosts::of(TenantIdentity, InstanceAddresses)`. `Settings::authHost()`,
  `issuer()` and their siblings go in slice 2: every reader asks the scope's `TenantHosts`.
- **`TenantRepository`**: `byId()`, `bySlug()`, `page()`, `add()`, `lockForChange()`, `save()`,
  `delete()`. Its rows are not behind a policy for reading (resolution reads them before any scope),
  and are written only from the system tenant's scope (a policy on `INSERT`, `UPDATE`, `DELETE`).
- **Events**: `TenantCreated`, `TenantRenamed`, `TenantDeleted`, recorded by the configuration
  trail as `tenant.created`, `tenant.updated`, `tenant.deleted`, in the **system** tenant's trail.

### Application: `Application\Tenancy`

- **`TenantScope`** (a plain class, no I/O): `within(TenantIdentity $tenant, callable $work): mixed`
  enters the tenant, runs the work and restores the previous scope, whatever the work throws;
  `current(): TenantIdentity` and `hosts(): TenantHosts`, which throw `NoTenantInScope` outside a
  scope; `entered()`, null outside one, for whoever carries the scope over (deferred tasks).
  Scopes nest only to the same tenant or from the system tenant's (a worker's loop); anything else is a
  `LogicException`. Secondary adapters read it (`Database`, the Redis key builder), so it is an
  application class they depend on, never a port one of them implements: rule 4 holds.
- **`ResolveTenant`**: `byHost(string): ?TenantIdentity`, the exact comparison of §2 (ignoring case,
  RFC 3986 §3.2.2), and `bySlug()` for the console.
- **`CreateTenant`**, **`ReadTenants`**, **`RenameTenant`**, **`DeleteTenant`**: the lifecycle
  (§5.3, §5.4), each refusing outside the system tenant's scope (`SystemTenantRequired`).
- **`RegisterManagementApi`** and **`RegisterAuthorizationApi`** run in the scope they are called in;
  the tenant permissions are registered on the system tenant's Management API only.
- **`DeferredTasks`**: the port's contract gains "a task runs in the tenant that deferred it";
  `AfterResponseTasks` keeps the tenant with each closure.

### Persistence

- **`Database`** reads `TenantScope` before each statement: when the scope's tenant differs from the
  connection's, it runs `SELECT set_config('clavia.tenant_id', :id, false)` first. The first
  statement of a connection also checks the role (one query: `rolsuper`, `rolbypassrls`, ownership of
  `users`) and throws `RowSecurityBypassed` if the role escapes the policies.
- **Repositories** add `tenant_id = :tenant` to every read, update and delete, and write `tenant_id`
  on every insert, from the scope. `Search::narrowedBy()` takes it like any other filter.
- **Migrations**:
  - `0070_tenants`: the `tenants` table (`id`, `slug` unique and nullable, `name`, `is_system`,
    `created_at`; a partial unique index makes one system tenant), the system tenant inserted with a
    fixed id, `clavia_current_tenant()` (`NULLIF(current_setting('clavia.tenant_id', true), '')::uuid`,
    `STABLE`), and the policies on `tenants` itself.
  - `0071`–`0075`, one per group of tables (§9): `tenant_id uuid NOT NULL REFERENCES tenants ON
    DELETE CASCADE`, added with the system tenant's id as its default, so PostgreSQL writes no row
    (a constant default is a catalogue change since PostgreSQL 11), then the default changed to
    `clavia_current_tenant()`; `UNIQUE (tenant_id, id)` on each parent; every unique constraint and
    foreign key rebuilt with `tenant_id` first; `ENABLE ROW LEVEL SECURITY`; the policy.
    Rebuilding indexes locks the tables they belong to; `CREATE INDEX CONCURRENTLY` cannot run in a
    migration, so an upgrade of a large deployment needs a maintenance window (`docs/PRODUCTION.md`).
- Referential actions bypass row security (PostgreSQL runs them as the owner), so deleting a tenant
  row from the system tenant's scope takes every row of the tenant with it.

### Redis

`Redis\Keys` becomes an object built with the `TenantScope`: `forSecret(prefix, secret)` is
`<prefix>:<tenant id>:<digest>`, `forIdentifier()` likewise. The counters per client address
(`ClientFailureThrottle`, `LoginThrottle` by address, the send limits per address, registration
per address) take `Keys::instanceWide()`, by name, so each such counter is a visible decision.

## 5. Flows

### 5.1 A request

1. Caddy accepts the TLS connection only for a host it holds a certificate for, obtained after
   `GET /tls/ask?domain=` answered `200` (§6.4), and with `strict_sni_host` refuses a `Host` other
   than the SNI name.
2. `TenantMiddleware`, first after `ErrorHandler`, reads the request's host and asks `ResolveTenant`:
   - `auth.{root}`, `management.{root}`, or the host of `CLAVIA_ISSUER_URL`: the system tenant;
   - `auth.{label}.{root}` or `management.{label}.{root}`, where `{label}` is a valid slug of an
     existing tenant: that tenant;
   - anything else: `404`, with no body describing why, before routing, audit or metrics.
3. It runs the rest of the pipeline in `TenantScope::within()`.
4. Caddy decides which paths each kind of host answers (`/api/v1` only on `management.*`); PHP
   checks the kind of host again where Caddy is the only rule today (`ManagementApiMiddleware`,
   `ProvisioningMiddleware`, `AccessApiMiddleware` refuse an `auth.*` host), so the Caddyfile is no
   longer the only wall between the surfaces.
5. Deferred tasks run after the response, each in the tenant it was deferred in.

### 5.2 A console command or a worker

1. `bin/clavia` takes a global `--tenant=<slug>` (absent: the system tenant), resolves it with
   `ResolveTenant::bySlug()` (unknown: exit 64), and runs the command in its scope.
2. The workers (`jobs:run`, `webhooks:deliver`, `fga:sync`, `clients:purge-unused`, `audit:purge`)
   without `--tenant` read the tenants and take each in turn, in its own scope, within the run's
   budget, starting each run where the last one stopped (so the last tenants are not always the ones
   left out of a run that runs out of time). A failure in one tenant is logged by tenant id and does
   not stop the others.

### 5.3 Creating a tenant (`POST /api/v1/tenants`, `create:tenants`; `tenants:create`)

1. Refused outside the system tenant's scope (`404` on another tenant's host: the operation does not
   exist there).
2. The slug and the name are read; a malformed slug or a reserved one is `422` at `/slug`.
3. One transaction, from the system tenant's scope: the tenant row (a taken slug is `409`, the
   unique constraint deciding), `TenantCreated`. Then, in the new tenant's scope and the same
   transaction: the default pool, the Management API and, with `CLAVIA_FGA_URL`, the Authorization
   API; a signing key with its next key, the encryption keys and the SAML service provider keys
   (the `postgres` backend); the bootstrap client (`client_credentials`, first-party, granted every
   Management API permission); with `administrator`, an account in the default pool without a
   password and an `administrator` role holding every Management API permission. The new tenant's
   trail records these as the system's acts.
4. After the commit, the administrator's invitation is mailed from the new tenant
   (`SendPasswordLink`'s mail, its link on the tenant's auth host). A failed mail is logged; the
   answer says `invitation: "failed"` and the operator sends it again with the tenant's own API.
5. `201` with the tenant (§6.1), its hosts and issuer, and the bootstrap client's id and secret,
   shown once.

### 5.4 Deleting a tenant (`DELETE /api/v1/tenants/{tenant_id}?confirm=delete`, `delete:tenants`)

1. The system tenant is `409`; without `confirm=delete` it is `400`, nothing deleted.
2. The ids of the tenant's OpenFGA stores are read in its scope.
3. One transaction from the system tenant's scope: the tenant row deleted (every row of the tenant
   cascades), `TenantDeleted` in the system tenant's trail.
4. After the commit, each store is deleted from OpenFGA, best effort, a failure logged by store id.
5. `204`. From then on its hosts are `404`, Caddy's `ask` refuses them, and its Redis keys expire
   unreachable.

### 5.5 Upgrading an existing deployment

1. The operator creates the application role (`docs/PRODUCTION.md`) and sets its password.
2. `db:migrate`, as the owner, creates `tenants` and the system tenant, adds `tenant_id` everywhere
   with the system tenant's id, switches on the policies and grants the application role.
3. The server starts as the application role. Nothing visible changes: same hosts, same issuer,
   same keys, same tokens.

## 6. Interfaces

### 6.1 Management API (`docs/openapi/management-api.yaml`)

On the system tenant's management host only. On any other tenant's host the paths answer `404`, and
its Management API is never granted the four permissions.

| Operation | Scope | Body or parameters | Answer |
|---|---|---|---|
| `GET /api/v1/tenants` | `read:tenants` | `q`, `page`, `per_page`, `ids` | `{items, total, page, per_page}`, newest first, the system tenant included |
| `POST /api/v1/tenants` | `create:tenants` | `{slug, name, administrator?: {email}}` | `201`: the tenant, `bootstrap_client: {client_id, client_secret}` once, `invitation: "sent" \| "failed" \| null` |
| `GET /api/v1/tenants/{tenant_id}` | `read:tenants` | | The tenant |
| `PATCH /api/v1/tenants/{tenant_id}` | `update:tenants` | `{name}` | The tenant; the slug is not a field |
| `DELETE /api/v1/tenants/{tenant_id}` | `delete:tenants` | `confirm=delete` | `204`; `409` for the system tenant |

A tenant: `{id, slug (null for the system tenant), name, system, issuer, hosts: {auth, management},
created_at}`. Examples follow the document's cast: tenant `acme-reports`, "Acme Reports". A new
`Tenants` tag with its `x-displayName`; a guide, `docs/guides/tenants.md`, for whoever operates an
instance: creating a tenant, the bootstrap client, the hosts and TLS, deleting.

### 6.2 OAuth 2.1 and OpenID Connect

Nothing changes in shape. On a tenant's auth host, discovery, the JWKS, every endpoint and every
page are that tenant's: `iss` and every URL in discovery come from `TenantHosts`, the JWKS lists its
keys only. `docs/openapi/authorization-server.yaml` (whose server is `/`, relative) says once, in its
introduction, that every tenant serves it at its own auth host.

### 6.3 Console

`--tenant=<slug>` on every command. `tenants:create <slug> <name> [--administrator=<email>]`
(prints the bootstrap client once), `tenants:list`, `tenants:delete <slug> --confirm`. The commands
that set up one tenant (`management-api:register`, `keys:*`, `encryption-keys:*`, `saml-keys:*`,
`clients:*`, `roles:*`, `apis:user-access`) work in the tenant named. `seed-dev` makes a second
tenant, `acme`, with its own user and client.

### 6.4 Edge

- `GET /tls/ask?domain=<host>` on `:8081` (`CLAVIA_LISTENER=internal`, like `/metrics`): `200` when
  the host is one `ResolveTenant::byHost()` knows, `404` otherwise. Never on a public host.
- The production Caddyfile (Compose and Helm): `on_demand_tls { ask http://localhost:8081/tls/ask }`,
  one site per kind of host matched by `host` patterns (`auth.{root}`, `auth.*.{root}`, and the same for
  `management`), `strict_sni_host on`. Behind an Ingress (`CLAVIA_CADDY_SCHEME=http`), TLS is the
  Ingress's, and `docs/PRODUCTION.md` says it needs a certificate per tenant (`*.{slug}.{root}`) or
  on-demand issuance of its own. `DeploymentKitTest` keeps both Caddyfiles agreeing.
- Development: each tenant's hosts in `/etc/hosts`, and a certificate covering `*.acme.clavia.test`
  (§10 lists what the maintainer's files need).

### 6.5 The dashboard (clavia-auth/clavia-dashboard)

The dashboard on the system tenant's management host gains a **Tenants** page: list, create (the
bootstrap client's secret shown once, as the dashboard shows secrets today), rename, delete with
confirmation. Running the dashboard for another tenant is the open question 1.

### 6.6 The SDKs

Nothing to build: they learn the issuer from discovery. Their documentation says that an
application of a tenant names the tenant's issuer, `https://auth.{slug}.{root}`.

## 7. Security rules

1. **No tenant from an unknown host.** The host selects a tenant only by exact equality with a host
   Clavia derives; anything else is `404` before routing; nothing Clavia writes is built from the
   header (`TenantResolutionTest`, with hosts differing in case, a trailing dot, a port, an extra label,
   a punycode label).
2. **No query outside a scope.** Outside `TenantScope::within()`, `current()` throws, `clavia.tenant_id`
   is unset, and every policy matches nothing: a read finds no row and an insert fails its `NOT NULL`.
3. **No row of another tenant.** Each repository filters by the scope's tenant, and each table's
   policy filters again; the application role can bypass neither (it is refused at connection).
4. **No reference across tenants.** Foreign keys include `tenant_id`.
5. **No oracle across tenants.** Every unique constraint starts with `tenant_id`; Redis keys of tenant
   state start with the tenant id; no answer ever names another tenant.
6. **No token across tenants.** A tenant's tokens are recorded in its rows, so introspection,
   revocation, userinfo, the Management API, SCIM and the Authorization API find nothing of another
   tenant's. Its JWTs carry its `iss` and are signed with its keys, published at its JWKS only. Its
   Management API's audience names its management host.
7. **A passkey belongs to its tenant's host.** A tenant's RP ID is its auth host. No page names
   another tenant's RP ID. `CLAVIA_WEBAUTHN_RP_ID` set to a parent (`{root}`) stays the system tenant's,
   with a warning once a tenant exists: credentials scoped to `{root}` can be asked for from any of its
   subdomains, so only Clavia's pages, which never ask for them, stand in between.
8. **Same-site is not same-tenant.** The CSRF-less POSTs check `Sec-Fetch-Site` or `Origin` (§2).
9. **The system tenant manages tenants, never their content.** Its tokens are tokens of its own
   tenant: by rule 6 they reach nothing of another's.
10. **Work after the response and in workers is scoped.** A deferred task runs in its tenant; a worker
    enters each tenant's scope before touching its rows.
11. **Secrets stay once.** The bootstrap client's secret is returned once and stored as its digest.

## 8. Tests

- **Architecture**, an integration test over `pg_catalog`: every table but `tenants` has
  `tenant_id NOT NULL`, row-level security enabled and the one policy; every unique index and every
  foreign key between tenant tables leads with `tenant_id`. Until the last migration slice it holds a
  list of the tables still to move, which only shrinks.
- **The role**: `Database` refuses a superuser, a `BYPASSRLS` role and the owner (integration).
- **Fail closed**: with no scope, each repository's read finds nothing and its write fails.
- **Isolation contract** (`test/Support/Contract/TenantIsolationContract`), run by every repository's
  integration test and its double: what tenant A wrote, tenant B neither reads, counts, updates,
  deletes nor collides with (the same address, client id, role name, slug of anything).
- **Acceptance, two tenants** (`TenantsTest`): discovery and JWKS differ; A's ID token does not verify
  against B's JWKS; A's access token is refused by B's userinfo, introspection, revocation, Management
  API, SCIM and Authorization API; the same address signs up in both and each account signs in to its
  own; A's session cookie means nothing to B; an unknown host is `404`; `/api/v1/tenants` is `404` on
  B's host; the tenant scopes are refused to B's tokens; creating and deleting a tenant, its trail,
  its stores gone.
- **The console and the workers**: `--tenant`; each worker reaches every tenant and stops at none.
- **Deferred tasks**: a back-channel logout from tenant B is signed with B's key and names B's issuer.
- **Unchanged for the system tenant**: the whole suite, `DiscoveryAgreesWithDocumentTest`, and the
  conformance baseline.
- **End to end**: the stack makes `acme`; a scenario signs in to each tenant and crosses nothing.
- **Conformance**: the Basic OP and Config OP plans run also against `auth.acme.clavia.test`, with the
  same baseline.

## 9. Slices

Each is one pull request, and updates `CLAUDE.md` where it changes a rule or a flow.

1. **Tenants and their hosts.** `Domain\Tenancy`, `TenantScope`, `ResolveTenant`, `TenantHosts`;
   migration `0070_tenants`; `TenantMiddleware`, unknown hosts `404`; `--tenant` on the console;
   deferred tasks keep their tenant. Only the system tenant exists. *Done when* the suite and the
   conformance baseline are unchanged, an unknown host is `404`, and `TenantResolutionTest` passes.
2. **Hosts from the scope.** Every reader of `Settings::issuer()`, `authHost()`, `managementHost()`,
   `managementApiAudience()`, `authorizationApiAudience()`, `scimBaseUrl()`, `webauthnOrigin()` and
   the RP ID reads `TenantHosts` from the scope (about 45 factories, the use cases and handlers they
   build); the `Settings` methods go. The surfaces check their kind of host; the CSRF-less POSTs check
   `Sec-Fetch-Site`. *Done when* no factory reads a host from `Settings`, and an acceptance test with a
   second tenant row (no data of its own yet) gets that tenant's discovery.
3. **The application role and row security.** The two roles and the settings of §3; `Database`
   follows the scope and refuses a role that bypasses the policies; `db:migrate` grants; the
   architecture test with its shrinking list; Compose, the end-to-end stack and the test environment
   connect as the application role. *Done when* the suite runs as the application role and the role
   test passes.
4. **Tenant ids, identity** (`0071`): users, external identities, MFA factors, recovery codes,
   passkeys, connections, client connections, consents. *Done when* their repositories pass the
   isolation contract and leave the architecture test's list.
5. **Tenant ids, clients and APIs** (`0072`): clients, logos, registrations, initial access tokens,
   resource servers, permissions, client grants, roles, role permissions, user roles,
   authorization clients. *Done when* as 4.
6. **Tenant ids, tokens** (`0073`): authorization codes, access tokens, refresh tokens. *Done when*
   as 4.
7. **Tenant ids, keys** (`0074`): signing keys and their certificates, encryption keys, SAML service
   provider keys and remote certificates; a composite signer that gives the system tenant the
   configured backend and every other tenant `postgres`. *Done when* as 4, and two tenants publish
   different JWKS.
8. **Tenant ids, operations** (`0075`): audit events, webhook endpoints and deliveries, user jobs
   and outputs, provisioning tokens, provisioned accounts, SCIM groups and members, the identity
   feed's outbox. *Done when* as 4, and the architecture test's list is empty.
9. **Redis and OpenFGA.** Tenant keys, instance-wide counters by name, store names. *Done when* a
   session id, a handle and a code of A mean nothing to B (acceptance).
10. **The tenant lifecycle.** `CreateTenant`, `ReadTenants`, `RenameTenant`, `DeleteTenant`; the
    four permissions; the operations, examples and guide; the console; the events and their trail;
    `seed-dev`'s `acme`. *Done when* `TenantsTest` passes and the guide's checks pass.
11. **Workers across tenants.** *Done when* each worker serves two tenants in one run, and a failure
    in one leaves the other served.
12. **The edge.** `/tls/ask`; both Caddyfiles; `DeploymentKitTest`; the Compose and Helm kits;
    `docs/PRODUCTION.md` (hosts, TLS, the roles, upgrading). *Done when* the end-to-end stack serves
    `auth.acme.clavia.test` over TLS and refuses a host no tenant has.
13. **The isolation sweep.** The end-to-end scenario and the conformance run against `acme`; the
    status of this document becomes **built**. *Done when* both pass with the system tenant's baseline.

Order: 1 → 2 → 3 → (4 to 8, 9) → 10 → (11, 12) → 13. In the dashboard: the Tenants page after 10.

**Slices 4 to 8 were built as one** (#482 to #486, migration `0071_tenant_ids`): their tables reference one
another by single-column keys (connections by name from jobs, SCIM and provisioning; users by id from tokens
and roles; clients and APIs from consents), so no group could lead its keys with `tenant_id` while another had
none. Built with them, #495: on a remote backend the provider keeps the system tenant's keys, and every other
tenant's are this server's to make, rotate and revoke (`KeyCustody`).

## 10. What the maintainer's files need

None of these is changed by the slices; each is reported in the pull request that needs it.

- `.env.example`: `CLAVIA_POSTGRES_APP_USER`, `CLAVIA_POSTGRES_APP_PASSWORD`, and a word on
  `CLAVIA_DATABASE_MIGRATION_URL` (slice 3).
- `Makefile`: `make migrate` and `make db-status` run as the owner (they call `bin/clavia`, which picks
  `CLAVIA_DATABASE_MIGRATION_URL` itself, so perhaps nothing); `make reset` recreates the role
  (slice 3).
- `setup-ssl.sh`: a certificate for `*.acme.clavia.test` beside `*.clavia.test`, and the hosts of
  `acme` (slice 10).
- `.github/workflows/ci.yml`: the test database's application role, if the CI's PostgreSQL service
  cannot create it from an init script (slice 3).

## 11. Changes to CLAUDE.md

- *Hosts*: the host per tenant, resolution by exact match, the system tenant; "Not built:
  multi-tenancy" goes.
- *Storage split*: `tenant_id`, row-level security, the two roles.
- *The domain*: the `Tenancy` context.
- *Security invariants*: rules 1 to 10 of §7, the CSRF-less POSTs under *Browser*.
- *Conventions, Persistence*: the scope, unique constraints and foreign keys leading with `tenant_id`;
  *Redis*: tenant keys and instance-wide counters.
- *Commands*: `--tenant`, `tenants:*`.

## 12. Open questions

1. **The dashboard of a tenant other than the system one.** The dashboard is one confidential client
   with fixed credentials today; serving every tenant means one client and one secret per tenant, held
   by the dashboard. *Recommendation:* in 0.17 the dashboard serves the system tenant only (the
   Tenants page included); the dashboard repository designs serving every tenant after it, once part 2
   settles how a tenant's administrators sign in.
2. **Refusing a role that bypasses row security in development too.** *Recommendation:* yes, in every
   environment: the suite must run as production does, or it proves nothing about isolation. The
   development Compose creates the role from an init script.
3. **How many tenants a worker's run can serve.** Taking every tenant in turn each minute is fine for
   hundreds. *Recommendation:* accept it for 0.17, measure, and queue work by tenant only if a run
   stops reaching them all.
