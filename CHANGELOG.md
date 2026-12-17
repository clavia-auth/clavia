# Changelog

All notable changes to Clavia are written here, for the people who run it. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Clavia follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.22.0] - 2026-12-17

**The dashboard manages organizations, branding, custom domains and tenant keys.** Released beside dashboard 0.22.0,
which brings the pages for what Clavia 0.19 to 0.21 added. Clavia itself changes nothing but its number, so the
deployment kits name a dashboard of the same minor version.

**Upgrading from 0.21**: deploy this release and dashboard 0.22.0 (the kits default to both). Nothing else: no
migration, no setting, no new scope, no new dependency. A tenant whose Management API was registered before 0.21
needs `bin/clavia management-api:register` there first (`--tenant=<slug>`), or the dashboard's sign-in is refused
(`invalid_scope`), as the 0.21.0 steps say.

## [0.21.0] - 2026-12-17

**Custom domains and tenant keys.** A tenant can serve its sign-in pages and endpoints on a domain of its own, proven
by a `TXT` record, each host an issuer of its own; and, with a key management service, a tenant other than the system
one can keep its signing, encryption and SAML keys there. This completes multi-tenancy
(`docs/design/multi-tenancy-organisations.md` is built).

**Upgrading from 0.20**: deploy dashboard 0.21.0 with this release (the kits default to it), and take the kit's
Caddyfile (`deploy/helm/clavia/files/Caddyfile`, which both kits use). Then:

1. Run `bin/clavia db:migrate` (migrations `0080` and `0081`).
2. Run `bin/clavia management-api:register` in each tenant (`--tenant=<slug>`, and once without for the system
   tenant) to define `read:custom_domains`, `create:custom_domains` and `delete:custom_domains`, then grant them to
   whoever manages a tenant's domains.
3. Schedule `bin/clavia domains:check` daily (both kits do). It does nothing while custom domains are off.
4. To serve custom domains, set `CLAVIA_CUSTOM_DOMAINS=true` and `CLAVIA_CUSTOM_DOMAIN_TARGET`, and pass
   `CLAVIA_CUSTOM_DOMAINS` to Caddy as well (both kits do); docs/PRODUCTION.md §11.

Two new settings, `CLAVIA_CUSTOM_DOMAINS` (off by default) and `CLAVIA_CUSTOM_DOMAIN_TARGET`. Two migrations, `0080`
and `0081`. No new dependency.

### Added

- **Custom domains** (#518): a tenant's sign-in pages and endpoints on a domain of its own (`login.acme.example`),
  beside `auth.{slug}.{domain}`, which keeps serving. Its operators add one (`POST /api/v1/custom-domains`, with three
  new scopes: `read:custom_domains`, `create:custom_domains`, `delete:custom_domains`), publish the `TXT` record it
  names, and ask for it to be looked for (`POST …/{custom_domain_id}/verify`); from then on the domain serves the
  tenant, and Caddy gets its certificate on demand. A new daily command, `bin/clavia domains:check`, looks for every
  verified domain's record again, and switches off one missing it for seven days. Each host is an issuer of its own:
  what a host issues (a code, a refresh token, a device code, a pushed request, a session) is used there alone, and
  introspection and back-channel logout name the issuer it was issued by. The guide, *Custom domains*, says how.
  **Two settings**, `CLAVIA_CUSTOM_DOMAINS` (off by default; Caddy reads it too, so pass it to Caddy's container) and
  `CLAVIA_CUSTOM_DOMAIN_TARGET` (the host a domain's `CNAME` points at, required with it). **Migration `0080`**. After
  upgrading, schedule `domains:check` daily (both kits do), and run `bin/clavia management-api:register` in each
  tenant to define the scopes.
- **KMS keys for every tenant** (#519): with a key management service (`CLAVIA_SIGNING_BACKEND`, `CLAVIA_SAML_KEY_BACKEND`),
  a tenant other than the system one can keep its signing, encryption and SAML keys there too, named by the system
  tenant's operators (`PUT|GET /api/v1/tenants/{tenant_id}/keys`, `update:tenants`, `read:tenants`) with the
  instance's credentials. Each new reference is checked at the provider before it is saved; a reference names one
  tenant's key. Once a usage is at the provider, the tenant's own keys of that usage are no longer published, at once,
  with no grace. **Migration `0081`**.

### Changed

- With a remote signing or SAML key backend, the warning `bin/clavia` prints no longer says that every other tenant's
  keys are in the database: it says the settings name the system tenant's keys at the provider, and that another
  tenant's are the database's unless named at the provider for it.

## [0.20.0] - 2026-12-17

**Branding.** A tenant's sign-in pages can wear its look instead of Clavia's: a name, an accent colour, page
backgrounds and a logo, for the tenant and for each of its organisations, falling back value by value (the
organisation's, the application's, the tenant's, Clavia's); and a stylesheet of the tenant's own, held to an
allowlist and served as Clavia writes it out.

**Upgrading from 0.19**: deploy dashboard 0.20.0 with this release (the kits default to it). Then:

1. Run `bin/clavia db:migrate` (migrations `0077` to `0079`).
2. Run `bin/clavia management-api:register` in each tenant (`--tenant=<slug>`, and once without for the system
   tenant) to define `read:branding` and `update:branding`, then grant them to whoever sets the tenant's look.

No new setting. Three migrations, `0077` to `0079`. One new dependency, `sabberworm/php-css-parser`.

### Added

- **A tenant's branding** (#515): a tenant's sign-in pages can wear its look instead of Clavia's: a display name above
  the heading, an accent colour, a page background for each colour scheme (refused unless the pages' text keeps a
  contrast of 4.5:1 on it) and a logo. Its operators set them through its Management API (`GET|PATCH /api/v1/branding`,
  `GET|PUT|DELETE /api/v1/branding/logo`, with two scopes, `read:branding` and `update:branding`), and every page of
  the tenant wears them, error pages included. An application's own look still wins where it sets one: its colour,
  its logo and its name. Each change is in the audit trail (`branding.updated`). The guide, *Branding*, says how.
  **Migration `0077`**. After upgrading, run `bin/clavia management-api:register` in each tenant (`--tenant`) to define
  the two scopes, then grant them.
- **An organization's branding** (#516): an organization's colours, page backgrounds and logo
  (`/api/v1/organizations/{organization_id}/branding` and `…/logo`, the same two scopes), worn by the pages of a request
  that names it, over the application's and the tenant's, value by value; its name is its display name, shown above
  the heading. **Migration `0078`**.
- **A tenant's own stylesheet** (#517): `PUT|GET|DELETE /api/v1/branding/css` (the branding scopes). It is parsed and
  held to an allowlist (no at-rule but `@media`, `@supports`, `@keyframes`; no function but `var()`, `calc()`,
  `min()`, `max()`, `clamp()`, the colour functions and the two gradients; no escape, no `!important`, 32 KiB), each
  refusal pointed at its line, and served as Clavia writes it out from the parse, never as sent, in a cascade layer of
  its own that styles over Clavia's rules; a page where a person decides (a consent, a device's approval) or that
  carries a notice (an application nobody checked, a device's warning) is served without it. The classes and custom properties a
  stylesheet may rely on are listed in the guide, *Branding*: they are public from this release, and a change to one
  is said here as a breaking change. **Migration `0079`**. A new dependency, `sabberworm/php-css-parser`.

### Changed

- The branding stylesheets set the links' colour themselves (`--link: var(--accent-link)`) instead of `auth.css`
  selecting it with `:has()`, inside a cascade layer, `clavia-branding`; Clavia's own rules are in `clavia`.

## [0.19.0] - 2026-12-17

**Organisations.** A tenant's applications can now serve companies: organizations with their members, roles given
within one, sign-in for one (`organization`, the client's `organization_usage`), tokens naming it (`org_id`,
`org_name`), and, for an API using fine-grained authorization, its memberships written to OpenFGA. It also fixes how
the identity feed keeps an API's OpenFGA store in step, and takes Guzzle's fix of 2026-12-17 (below, under Security).

**Upgrading from 0.18**: deploy dashboard 0.19.0 with this release (the kits default to it). Then:

1. Before upgrading, rename any custom claim called `org_id` or `org_name` (an API's or an application's `claims`),
   and any type of an authorization model called `organization`: both names are now Clavia's, and migration `0076`
   refuses to run while a stored model declares that type.
2. Run `bin/clavia db:migrate` (migrations `0073` to `0076`).
3. Run `bin/clavia management-api:register` in each tenant (`--tenant=<slug>`, and once without for the system
   tenant) to define the organisation scopes, then grant them to whoever manages organisations.
4. With fine-grained authorization on, run `bin/clavia fga:resync <api>` for each API that uses it.

No new setting. Four migrations, `0073` to `0076`.

### Added

- **Organizations** (#511): the companies an application serves, inside a tenant, and who belongs to them. The
  Management API makes, lists, reads, renames and deletes them (`/api/v1/organizations`), adds and removes members
  (`…/{organization_id}/members`) and lists a person's (`/api/v1/users/{user_id}/organizations`), with four scopes,
  `read:organizations`, `create:organizations`, `update:organizations` and `delete:organizations`. An organization has
  an id that never changes, a name unique in the tenant, a display name and metadata (the rules of `app_metadata`);
  any person of the tenant may belong, to several. Each change is in the audit trail (`organization.*`). The guide,
  *Organizations*, says how. **Migration `0073`**. After upgrading, run `bin/clavia management-api:register` in each
  tenant (`--tenant`) to define the four scopes, then grant them: an `Administrator` role does not gain them by itself.
- **Roles within an organization** (#512): the tenant's roles given to a member for one organization alone
  (`…/organizations/{organization_id}/members/{user_id}/roles`, `read:roles` and `update:roles`). Inside it a person
  holds their tenant-wide roles and those; outside it, the tenant-wide ones alone; leaving it takes them.
  `GET /api/v1/users/{user_id}/permissions?organization=` shows what a person holds there. The trail's
  `user.roles_changed` names the organization. **Migration `0074`**.
- **Signing in for an organization** (#513): an application's requests may name an organization (`organization`, by
  its id or its name, at `/oauth2/authorize`, `/oauth2/par` and `/oauth2/device/code`), as the client's new
  `organization_usage` says: `deny` (the default, so nothing changes for an existing client), `allow` or `require`.
  Only a member is answered; with `require` and none named, the person chooses among theirs after signing in
  (`/auth/organization`). Roles are counted with those given there, consent is given for it, and every token names it
  (`org_id`, `org_name`), in the ID token, JWT access tokens, introspection and userinfo; a refresh, introspection and
  userinfo ask again whether the person is still a member. A request for the Management or Authorization API is never
  for an organization (`invalid_request`), so a role given within one never counts towards them. `org_id` and `org_name` are reserved claim names: **before
  upgrading, rename a custom claim called so** (an API's or an application's `claims`), or every token it would go into
  fails (`500`), as a stored mapping with a reserved name always does. **Migration `0075`**.
- **Organizations in fine-grained authorization** (#514): `organization` joins Clavia's types in an authorization model,
  declared exactly `define member: [user]`. In the store of every API whose model declares it, Clavia writes who
  belongs to each organization (`organization:<id>#member@user:<id>`) as members join and leave and organizations are
  deleted, and `fga:resync` writes them all; an API cannot write them itself. The facts a condition reads
  (`clavia.subject`) gain `organizations`, the ids of the person's organizations. **Migration `0076`**, which refuses to
  run while an API's model declares a type of its own called `organization`: rename it in that model before upgrading.

### Security

- **The identity feed brings one API's store into step one process at a time.** Two at once (the send after a
  response, `fga:sync`, `fga:resync`) could each read Clavia before the other wrote, and one write back in OpenFGA a
  role membership another change had just taken away, which then counted in the API's decisions until that person or
  role was sent again. Each store is now held while it is reconciled (a PostgreSQL advisory lock, released with the
  work or the connection), and Clavia is read while it is held. A worker that finds a store held puts the entry back
  for five seconds; `fga:resync` waits up to a minute for it. To check a store after upgrading, run
  `bin/clavia fga:resync <api>`.
- **Guzzle's advisory of 2026-12-17** (GHSA-jxpx-53gf-mvvw): `guzzlehttp/guzzle` moves to 8.8.1 (and
  `guzzlehttp/psr7` to 3.7.0). On a PHP application server running in the CLI, a request's `Proxy` header could be
  taken as the HTTP proxy for the calls it caused. Clavia runs under PHP-FPM, where Guzzle never read it, so no
  deployment of the kits was exposed; the update keeps it so whatever runs it.
- **Who holds a role is read with `read:users` too** (`GET /api/v1/roles/{role_id}/users`): it lists the holders as
  accounts, `app_metadata`, factors and passkeys included, which `read:roles` alone let a token read. A caller with
  `read:roles` and not `read:users` now gets `403`; grant it `read:users`, or count holders with `user_count` on the
  roles, which needs `read:roles` alone.

## [0.18.0] - 2026-12-17

**The dashboard of every tenant.** One dashboard serves each tenant on that tenant's own management host
(`management.{slug}.{domain}/dashboard`), signing its operators in with that tenant's issuer and a client Clavia
registers there, `clavia-dashboard`, which proves itself with the dashboard's key instead of a secret: client
authentication by key (`private_key_jwt`) is new, for any confidential client. It also takes Symfony's mail and
serializer fixes of 2026-12-16 (below, under Security).

**Upgrading from 0.17**: deploy dashboard 0.18.0 with this release (the kits default to it): on a tenant's host, an
older dashboard would show the system tenant's sign-in. Then, to give the other tenants their dashboard:

1. Give the dashboard a key (`DASHBOARD_CLIENT_KEY`, a private JWK; the dashboard's README says how to make one) and
   point Clavia at its public half: `CLAVIA_DASHBOARD_JWKS_URI=https://management.{domain}/dashboard/.well-known/jwks.json`.
2. Run `bin/clavia db:migrate` (migration `0072`), then `bin/clavia dashboard:register`: every tenant but the system
   one gets its `clavia-dashboard` client; tenants made from now on get it when made.
3. When ready, move the system tenant's dashboard client off its secret: `bin/clavia dashboard:register
   --include-system`, then the dashboard's `CLAVIA_CLIENT_ID=clavia-dashboard` and no `CLAVIA_CLIENT_SECRET`. The
   dashboard accepts the secret for the system tenant for one minor version (docs/PRODUCTION.md §7, §10).

Two settings: `CLAVIA_DASHBOARD_JWKS_URI` (unset: no tenant gets a dashboard client) and
`CLAVIA_CLIENT_ASSERTION_LIFETIME` (300 seconds, 30–600). One migration, `0072`.

### Added

- **A key instead of a secret: `private_key_jwt`** (#509, OIDC Core §9, RFC 7523): a confidential client registered
  with `token_endpoint_auth_method: private_key_jwt` and its public keys (`jwks` or `jwks_uri`) is given no secret
  and proves itself with a short JWT it signs, at the token, PAR, introspection, revocation and device code
  endpoints. The JWT's `aud` is the issuer or the token endpoint's URL (at PAR, its own URL too), its `jti` counts
  once, and it lives at most `CLAVIA_CLIENT_ASSERTION_LIFETIME` (300 seconds, 30–600). Discovery lists the method and
  `token_endpoint_auth_signing_alg_values_supported` (and introspection's and revocation's). Dynamic registration
  takes it with an initial access token and keys. **Migration `0072`** lets such a client hold no secret.
- **The dashboard's client in every tenant** (#510): with `CLAVIA_DASHBOARD_JWKS_URI` naming where the dashboard
  publishes its keys, every tenant gets `clavia-dashboard`, on its own management host, authenticated by that key
  (`private_key_jwt`), never by a secret per tenant: new tenants when made, the others with `bin/clavia
  dashboard:register`. The system tenant's dashboard client keeps its secret until `dashboard:register
  --include-system`, once a dashboard that signs in by key runs (docs/PRODUCTION.md §7, §10).
- **The dashboard on every tenant's management host** (clavia-dashboard#267): Caddy forwards `/dashboard` on
  `management.{slug}.{domain}` as on the system tenant's host, and the dashboard signs that tenant's operators in with
  that tenant's issuer and its `clavia-dashboard` client. Deploy a dashboard that signs in by key (0.18) with this
  release: an older one would show the system tenant's sign-in there.

### Security

- **Symfony's mail and serializer advisories of 2026-12-16**: `symfony/mailer`, `symfony/mime` and
  `symfony/serializer` move to 8.2.2 (and `egulias/email-validator` to 4.0.5), for ten advisories reported that day.
  Among them: bare line feeds that let a message's content be sent as SMTP commands (CVE-2026-149610), an address with
  angle brackets in its local part sent to another domain (CVE-2026-149607), and email headers that exhaust memory or
  take quadratic time (CVE-2026-149604, CVE-2026-149605, CVE-2026-149606). Clavia sends its mail through the first two
  (every sign-in code and link); the serializer is web-auth's, which reads passkey responses with it, where nested
  union types could be denormalized in exponential time (CVE-2026-151725).

## [0.17.1] - 2026-12-16

**A dependency's security patch.** `simplesamlphp/saml2` moves to 6.3.6 for three advisories that did not reach
Clavia, whose SAML adapter already made the checks they concern.

**Upgrading from 0.17.0**: nothing to do but take the image. The dashboard default moves with it to 0.17.1, the
first dashboard of this minor version, which follows with its Tenants page: until it is published, keep the dashboard
pinned to 0.16.0 (`CLAVIA_DASHBOARD_VERSION=0.16.0` with Compose, `dashboard.image.tag: "0.16.0"` with Helm), which
works with this release.

### Security

- **`simplesamlphp/saml2` 6.3.6** (#502), and no older version may be installed (`^6.3.6`). It fixes three advisories
  of 2026-12-14: certificate checks on HTTP-Artifact resolution
  ([GHSA-8w84-9p6j-p7h7](https://github.com/simplesamlphp/saml2/security/advisories/GHSA-8w84-9p6j-p7h7)), the
  "assertion encryption required" option
  ([GHSA-gqrp-mv93-vh39](https://github.com/simplesamlphp/saml2/security/advisories/GHSA-gqrp-mv93-vh39)), and several
  `AudienceRestriction` elements read as alternatives
  ([GHSA-h6p6-f4c4-89pm](https://github.com/simplesamlphp/saml2/security/advisories/GHSA-h6p6-f4c4-89pm)). None of
  them reached Clavia, which resolves no artifact, enforces required encryption itself and requires every
  `AudienceRestriction` to name it (SAML Core §2.5.1.4): the library's own defences are now sound as well.

## [0.17.0] - 2026-12-16

**Tenants.** One Clavia now serves several isolated tenants, each its own OpenID provider at `auth.{slug}.{domain}`
and `management.{slug}.{domain}`, with its own accounts, clients, keys, sessions and trail. Today's deployment
becomes the **system tenant**, on the hosts and with the issuer it has now, and manages the others. Isolation is held
twice: by every statement naming its tenant, and by PostgreSQL's row-level security under a database role of the
application's own. An end-to-end suite and the OpenID Foundation plans, run against a second tenant, prove nothing
crosses (docs/design/multi-tenancy.md, docs/guides/tenants.md).

**Upgrading from 0.16**, in this order:
1. **Create the application's database role before starting this release** (#481). Clavia no longer connects as the
   owner of the tables, whom row-level security does not bind, and refuses to start when both connections name the
   same role:
   1. as a role that may create roles (docs/PRODUCTION.md §3.1):
      `CREATE ROLE clavia_app LOGIN PASSWORD '…' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;`
   2. give the server both connections: `CLAVIA_DATABASE_URL` (or `CLAVIA_POSTGRES_APP_USER` and
      `CLAVIA_POSTGRES_APP_PASSWORD`) as that role, and `CLAVIA_DATABASE_MIGRATION_URL` (or `CLAVIA_POSTGRES_USER`
      and `CLAVIA_POSTGRES_PASSWORD`) as the owner, which `db:migrate` uses and which grants the new role on every
      run.

   The owner's credentials belong to the migrations alone: the Compose kit blanks them in `php` and `scheduler`, and
   the Helm chart now **requires `migrations.existingSecret`**, a Secret with `CLAVIA_DATABASE_MIGRATION_URL` that
   only the migrate Job receives (keep it out of `existingSecret`). The Compose kit's `db` service creates the role on
   a new volume only. In development, `make reset` makes it (and deletes the development data), or run the same SQL as
   `clavia` with the password `clavia_app`.
2. **Plan a quiet window for the migrations.** `0070` adds the `tenants` table, holding the system tenant. `0071`
   gives every table a `tenant_id` (the system tenant's for every row there is, a catalogue change that rewrites no
   row), rebuilds every key, unique index and foreign key with it first, and turns on row-level security. Rebuilding
   the keys locks each table while its indexes are made again.
3. **Everyone signs in again** (#487): Redis keys of tenant state now carry the tenant, so the sessions, sign-in
   handles, codes and counters per account written before the upgrade are not found after it. Nothing durable is
   lost.
4. **Take the release's Caddyfile** (#490): with Compose, the release's kit (it mounts
   `deploy/helm/clavia/files/Caddyfile`); with Helm, `helm upgrade`. It serves the tenants' hosts with certificates
   got on demand, and answers `421` to a request naming another host than its TLS handshake did.
5. **Register the new scopes** (#488): `bin/clavia management-api:register`, then `bin/clavia roles:create
   Administrator` again, so the system tenant's operators hold `create|read|update|delete:tenants`.
6. **The dashboard defaults to 0.17.0**, which follows this release with its Tenants page. Until it is published,
   pin the dashboard to 0.16.0, which works with this release: `CLAVIA_DASHBOARD_VERSION=0.16.0` (Compose) or
   `dashboard.image.tag: "0.16.0"` (Helm).
7. **Check what reaches Clavia by another name.** A request to a host no tenant has is a bare `404` before anything
   reads it, and `/api/v1`, `/scim/v2` and `/access/v1` answer on the management host alone, in PHP as at Caddy: a
   proxy or a probe that reached Clavia under another name must use one of its hosts (the internal listener, `:8081`,
   is unchanged).
8. **Forms of another origin are refused**: a POST to `/auth/logout`, `/auth/theme` or `/auth/language` must carry
   `Sec-Fetch-Site: same-origin` or an `Origin` equal to the sign-in origin, and is `403` otherwise. Browsers send
   both with Clavia's own forms; a page elsewhere that posted to these endpoints no longer can.

### Added

- **Tenants, the foundation** (#479, docs/design/multi-tenancy.md): every request runs in the scope of the tenant its
  host names, and every console command in the one `--tenant=<slug>` names (the system tenant without it; an unknown
  slug exits 64). Tasks deferred until after the response run in the tenant that deferred them.
- **Each tenant its own addresses** (#480): the issuer, discovery, the endpoints, the system APIs' audiences, the SCIM
  base URL, the passkeys' relying party, the SAML service provider's URLs and the certificates' names are the tenant
  in scope's, `auth.{slug}.{root}` and `management.{slug}.{root}` for a tenant other than the system one. The system
  tenant's are unchanged.
- **Each tenant its own rows and keys** (#482 to #486): every table is behind row-level security, and every
  statement names its tenant, so one tenant's accounts, clients, tokens, keys, trail, webhooks and jobs are invisible
  to another; the same address, client id, role name or API identifier may be in each. Each tenant signs with keys of
  its own and publishes them alone; with a remote signing or SAML key backend, the provider's keys are the system
  tenant's, and every other tenant's are kept in the database and managed like a `postgres` deployment's, through its
  Management API and `bin/clavia … --tenant` (#495). The system tenant's key operations still answer `409` there.
- **Each tenant its own Redis state** (#487): a session, a sign-in handle, a device code or a counter per account is
  found in its tenant alone; the counters per client address stay one per address across every tenant. A new API's
  OpenFGA store is named `clavia-<tenant id>-<api id>`.
- **Creating, renaming and deleting tenants** (#488, docs/guides/tenants.md): `POST|GET /api/v1/tenants`,
  `GET|PATCH|DELETE /api/v1/tenants/{id}` (`create|read|update|delete:tenants`, on the system tenant's management host
  alone, `404` on any other) and `bin/clavia tenants:create|list|delete`. A new tenant starts with the built-in
  connections, its Management API (and its Authorization API where `CLAVIA_FGA_URL` is set), its signing, encryption
  and SAML keys, and a bootstrap machine client whose secret is shown once; an administrator named at creation is
  made without a password and invited by mail from the tenant's own sign-in host. Deleting one (`?confirm=delete`,
  `--confirm`) deletes every row of it in one transaction, then its OpenFGA stores; the system tenant is never
  deleted. Recorded as `tenant.created`, `tenant.updated` and `tenant.deleted`, which webhooks can stream.
  `seed-dev` makes a second tenant, `acme`. The new scopes are registered on the system tenant's Management API the
  next time `management-api:register` runs (or `seed-dev`); grant them to whoever manages tenants.
- **The workers serve every tenant** (#489): without `--tenant`, `jobs:run`, `webhooks:deliver`, `fga:sync`,
  `clients:purge-unused` and `audit:purge` take each tenant in turn, in its own scope, within one budget for the run,
  and start the next run where this one stopped, so no tenant is always the one left out. A failure in one tenant is
  logged with its id and leaves the others served; the command then exits 1. With `--tenant`, a worker serves that
  tenant alone, as before. The schedule does not change.
- **Tenants' hosts at the edge** (#490): the production Caddyfile (Compose and Helm) serves every tenant's
  `auth.{slug}.{domain}` and `management.{slug}.{domain}` under the system tenant's rules, with a certificate got
  on demand at the first handshake, once Clavia confirms some tenant has the host (`/tls/ask`, on the internal
  listener alone). A host no tenant has gets no certificate. A request naming another host than its TLS handshake is
  now `421`. Behind an Ingress, list each tenant in the chart's `ingress.tenants` with its certificate. Each tenant
  needs DNS records of its own: `*.{domain}` covers one label (docs/PRODUCTION.md).
- **Tenant isolation, proved from outside** (#491): the end-to-end suite signs the same address in to the system
  tenant and to `acme` and checks that nothing crosses (ID tokens and keys, userinfo, sessions, passwords,
  Management API tokens); the OpenID Foundation plans run against `acme` too, held to the same baseline.

### Changed

- **The scheduled workers exit 1 when a tenant's part failed** (#489), the other tenants served all the same: an alert
  on the exit status now means some tenant was not served. The failure is logged with the tenant's id.
- **At the edge, plain HTTP to a host no tenant has is redirected to HTTPS**, where the TLS handshake refuses it,
  rather than answered `404` on port 80 (#490).
- **With passkeys on, a `CLAVIA_WEBAUTHN_RP_ID` set to the root domain is a warning** (#491): the system tenant's
  passkeys stay scoped to it, and every tenant's sign-in host is under it.

### Security

- **Row-level security under a role that cannot bypass it** (#481, #482 to #486): every table but `tenants` and
  `schema_migrations` has a `tenant_id` and one policy, and the application's role owns no table, is no superuser and
  has no `BYPASSRLS`, which Clavia checks at its first query. A statement that forgot its tenant finds nothing and
  writes nothing.
- **A certificate only for a tenant's host** (#490): Caddy asks Clavia before getting one on demand, so a name a
  scanner sends never reaches the certificate authority.

## [0.16.0] - 2026-12-15

**What the dashboard needs to know, and changes that no longer undo each other.** The Management API counts what the
dashboard's overview shows (sign-ins completed by a second factor, accounts created in a period), names a list of
users, clients or roles in one request, says which model version answered an operator's decision, and gives the API,
key and registration pages the facts they read around before: the roles on an API and how many hold each, how clients
may register, initial access tokens by state, when a key would retire, what revoking one would revoke, and whether
passwords are screened against breaches. Underneath, every change saved whole is made on the record as it is then,
limits hold when two requests reach them at once, and a change is made only if it is recorded.

**Upgrading from 0.15**:
- **Migration `0069`** runs on start: two indexes, `ix_users_created_at` and `ix_audit_events_amr`. It locks writes to
  `users` and `audit_events` while it builds them, which takes a moment on a large audit trail: upgrade at a quiet time.
- **The dashboard defaults to 0.16.0** (`CLAVIA_DASHBOARD_VERSION`, the chart's `dashboard.image.tag` back to its
  `appVersion`), released beside this one.
- **A client generated from the Management API's contract** sees three shapes change:
  - the items of `GET /api/v1/roles` are `ListedRole`, which adds `user_count`;
  - an operator's tried decision always has a `context`, with `model_id`;
  - `PATCH /api/v1/clients/{client_id}` and `PATCH /api/v1/connections/{name}` may answer `409` when the record
    changed while a URL was checked: read it again and send it again.
- **An image built otherwise than the published one** needs PHP's `dom`, `filter`, `intl` and `zlib` extensions, which
  `composer.json` now requires: `composer install` refuses to run without them.

### Added

- **`ids` on `GET /api/v1/users`, `/clients` and `/roles`** (#453): only the users, clients or roles with the ids
  given, each sent as a parameter of its own (`?ids=…&ids=…`), at most 100 and none twice, under the list's own scope.
  An id naming nothing is left out, not refused, and the other parameters still apply. It names the subjects of a page
  of an API's relationships (`user:<id>`, `client:<id>`, `role:<id>#member`) in one request per kind, where the
  dashboard read them one by one. Ids are repeated, never joined with commas: a client id may hold one.
- **Two counts for the dashboard's overview, each one call with `per_page=1` and its `total`** (#449).
  `GET /api/v1/audit-events?amr=mfa` lists the events whose `details.amr` names a method: one of the methods sign-ins
  record (`pwd`, `ext`, `otp`, `mfa`, `hwk`, `swk`, `user`), anything else `400`. The share of sign-ins completed by a
  second factor is the total with `type=authentication.succeeded&amr=mfa` over the total without `amr`.
  `GET /api/v1/users?created_since=…&created_until=…` lists the accounts created in a period, read as the audit
  trail's `since` and `until` are: the start included, the end excluded, a period ending before it starts `422`. The
  paging guide says how to count with them. Migration `0069` adds an index for each (`ix_users_created_at`,
  `ix_audit_events_amr`); it locks writes to `users` and `audit_events` while it builds them, which takes a moment
  on a large audit trail.
- **What the dashboard's API, key and registration pages need, from the Management API** (#431).
  - `GET /api/v1/roles?resource_server={id}` lists the roles granting at least one permission on that API: who loses
    access when it, or one of its permissions, goes.
  - Roles say how many people hold them, `user_count`, in the list and on one role (by hand or through a group,
    deactivated accounts included): one grouped count per page, never the holders read. The list's items are now the
    `ListedRole` schema; a person's roles (`GET /api/v1/users/{id}/roles`) are unchanged.
  - `GET /api/v1/client-registration` (`read:initial_access_tokens`) says how clients may register themselves, the
    `mode` (`off`, `token`, `open`, `CLAVIA_CLIENT_REGISTRATION`), and how many days `clients:purge-unused` keeps the
    ones never used (`CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME`, `_OPEN_UNUSED_LIFETIME`, `_OPEN_IDLE_LIFETIME`).
    The settings are read only.
  - `GET /api/v1/initial-access-tokens?state=` lists the tokens in one state now (`active`, `expired`, `used_up`,
    `revoked`), worked out by the same rule as the `state` each shows: revoked first, then expired, then used up.
  - `GET /api/v1/signing-keys` gives the active key `retires_until`: when it would leave the JWKS were the keys rotated
    now (null on every other key, and only in the list).
  - `GET /api/v1/signing-keys/{kid}/revocation` (`read:signing_keys`) is a dry run of a key's revocation: how many live
    access tokens it would revoke, those recorded with the key's `kid` counted exactly, older ones recorded without one
    estimated by when the key signed, by the revocation's own rule. On demand only; `409` with a remote backend, `404`
    for an unknown `kid`.
  - `GET /api/v1/password-screening` (`read:connections`) says whether a new password is checked against breached
    passwords (`{"breached_password_check": false}`, `CLAVIA_BREACHED_PASSWORD_CHECK`), so the dashboard's overview can
    warn that it is off. The setting is read only.

  No migration: the indexes the counts read exist already.

### Changed

- **A decision an operator tries names the model version it was asked against** (#453).
  `POST /api/v1/resource-servers/{id}/authorization/evaluation` now always answers a `context`, with `model_id` (the
  version, as `GET …/authorization/models` lists it) beside the reason for a denial: a permit is
  `{"decision": true, "context": {"model_id": "…"}}`. The version is the one in force when the question was read, so an
  answer is never shown beside a model saved since. The Authorization API's decisions (`POST /access/v1/evaluation`)
  are unchanged, AuthZEN's shape alone.

- **`composer.json` names the PHP extensions Clavia uses**: `dom`, `filter`, `intl` and `zlib` (and, for the tests,
  `libxml`, `sodium` and `tokenizer`). The published image has them all; an image built otherwise now fails at
  `composer install` rather than at the first sign-in page or SAML response. Dependencies updated: Psalm 7.36,
  PHPUnit 13.5, deptrac 4.7.3, webauthn-lib 5.3.19, and the optional `aws/aws-sdk-php` and `google/auth`.

- **`PATCH /api/v1/clients/{client_id}` and `PATCH /api/v1/connections/{name}` can answer `409`** (#468). A new
  back-channel logout URI, `jwks_uri` or OIDC issuer is now checked over the network before anything is locked, and the
  change is saved only if the client or connection has not changed meanwhile; if it has, the answer is `409` and
  nothing is changed: read it again and send it again. Before, the check ran while the record was locked, holding back
  any other change to it for as long as the network took.

### Fixed

- **An account is never left with no way in, and a passkey counts as one** (#471). Removing a passkey, removing the
  password for passkeys, and an operator's unlinking of an identity (`DELETE /api/v1/users/{id}/identities/{connection}`)
  each decided "the last way in" their own way, and the unlinking read the account without a lock, so an unlinking and
  a passkey's removal at once could both go through. They now ask one rule of the account they hold locked. Unlinking
  also stops refusing an account that still holds a passkey.

- **An emailed sign-in code fails closed when its account changes as it is used.** An account deleted, or moved to
  another address, between being found by the address and being marked verified is no longer signed in: the code
  proves nothing about it any more, and the person is sent back to start again, which looks the address up afresh.

- **Limits hold when two requests reach them at once** (#467): the twenty webhook endpoints, the passkeys an account
  may hold (`CLAVIA_PASSKEY_MAX_PER_USER`), and the last passkey of a pool account with no other way in. Each was
  counted, then acted on, with nothing held between, so two requests at once could both pass: twenty-one endpoints,
  one passkey too many, or both last passkeys removed. Each is now counted under a lock the other request takes too.

- **Two changes to the same client, connection, API, role, SCIM user or SCIM group no longer undo each other**
  (#464). Each read the record, changed its copy and saved it whole, so a change saved in between was written back
  over: an operator's `mfa_policy` reverted by a client's own RFC 7592 update, or an operator's change to an account
  by a directory's `PUT`. Each now locks the record in the transaction that saves it and works from it as it is then.
  A SAML metadata refresh or a change of fine-grained authorization that finds the record changed during its slow part
  answers `409`; a SCIM change answers `412` when the version it read is outdated.

- **A password reset, an address confirmation and a password removed for passkeys act on the account as it is then**:
  each read the account when it began and saved it whole, so a deactivation or another change made meanwhile could be
  written over. Each now locks the account's row and checks it again before saving; a link the change killed is
  refused, as it would have been a moment later.

- **An operator's change no longer undoes a webhook the worker has just switched off** (#451). Changing a webhook
  (`PATCH /api/v1/webhooks/{id}`) or rotating its secret read it without a lock and saved it whole, so a change made
  while `webhooks:deliver` switched the endpoint off for failing switched it back on and cleared why. Both now hold
  the endpoint's row until they commit, and the worker waits for them.

- **Signing in writes to an account as it is then, not as it was read.** Three sign-in paths wrote the whole account
  back from the copy they read at the start:
  - a password sign-in that hashes an old-cost password again;
  - an emailed code marking an address verified;
  - a social or OIDC sign-in linking an account by its verified address.

  A deactivation, a password reset or a change of address saved meanwhile could be written over. Each now locks the
  account's row and checks it again before saving. A password sign-in that loses that race is refused like a wrong
  password.

- **A webhook changed while `webhooks:deliver` is sending to it is obeyed at once** (#460). The worker read each
  endpoint once per run, so a new URL, or a switch-off, made during a run took effect only at the next one: up to the
  rest of that run's deliveries still went to the old URL, or to an endpoint switched off. It now reads the endpoint
  again before each attempt.

- **A change is made only if it is recorded** (#459). Many changes were saved before their audit event, their webhook
  deliveries and the identity feed's entry were written, so a failure writing those left the change made and
  unrecorded. This covered most Management API changes (users, roles, clients, connections, APIs, initial access and
  provisioning tokens, webhook deletion), SCIM deletions, a person's passkey renamed or removed, and a consent or a
  device approval. A role deleted that way, for one, kept its relationships in OpenFGA until the next `fga:resync`.
  They now save and record in one transaction: if either fails, neither happens. An operator's change to a user is
  also made on the account as it is then (its row locked), so it never overwrites a sign-in's or a directory's write.

## [0.15.0] - 2026-12-15

**Every sign-in page on the design system, and when a webhook was switched off.** The account, emailed sign-in,
two-factor, passkey, consent, device, sign-out and error pages are redrawn on the Clavia design system, in Inter, one
decision and one primary button each, in English and French; the emailed-code and sign-in-link pages wear the
application's look. A webhook says when it was switched off, and switching one on or off is its own audit event.

**Upgrading from 0.14**:
- **Migration `0068`** runs on start: when each webhook was switched off (below).
- **The dashboard defaults to 0.15.0** (`CLAVIA_DASHBOARD_VERSION`, the chart's `dashboard.image.tag` back to its
  `appVersion`), released beside this one.
- **The sign-in pages' Content Security Policy gains `font-src 'self'`** for their typefaces, served from
  `/auth/static/fonts/`. A proxy or a check that pins the policy word for word needs it.
- **Whoever reads webhook switches from the audit trail**: an operator switching a webhook off is now
  `webhook.disabled` (`reason: operator`) and on is the new `webhook.enabled`, no longer `webhook.updated`.
- **A script that drives the sign-in pages** may need a look: headings and button words changed on the account,
  emailed sign-in, two-factor, passkey, consent and device pages (below); form actions and field names did not, and
  the recovery codes' form now asks for its box to be ticked.

### Added

- **When a webhook was switched off** (#448): a webhook in the Management API carries `disabled_at`, the time it was
  switched off, by an operator or by Clavia after five days of failures. It is cleared when the webhook is switched on
  again, and `null` while it is on, or when it is not known.
  - **Migration `0068`** runs on start: the column, filled for webhooks Clavia switched off from the audit trail's
    `webhook.disabled`. A webhook an operator switched off, or whose events were purged, stays `null`: the trail never
    said which way an operator switched it, so the time is unknown, never guessed.
- **`webhook.enabled`** in the audit trail (#448): an operator switched a webhook on. Like every event type, a webhook
  can subscribe to it, and `GET /api/v1/audit-events?type=webhook.enabled` finds it.

### Changed

- **The sign-in pages use the design system's typefaces** (#408): Inter, and JetBrains Mono for codes and keys,
  served by Clavia itself from `/auth/static/fonts/` (the dashboard's subsets, under the SIL Open Font License), so
  nothing is loaded from another origin. The pages' Content Security Policy gains `font-src 'self'` and nothing
  wider; a proxy or a check that pins the policy word for word needs the new directive.
- **An operator switching a webhook off or on is its own audit event** (#448): off is `webhook.disabled` with
  `reason: operator` (Clavia's own keeps `reason: failing` and `days`), on is `webhook.enabled`. `webhook.updated` no
  longer lists `is_enabled`: it names only the other fields a request changed, and is not recorded when the switch was
  the only change. Asking for the state a webhook is already in records nothing. A SIEM or a webhook that read the
  switch from `webhook.updated` may need a look.

- **With `CLAVIA_BREACHED_PASSWORD_CHECK` on, the sign-up and password reset pages say so** (#439): under the new
  password field, "At least 8 characters." is followed by "Passwords found in known data breaches are refused." (in
  French too). With the check off, as by default, the hint is unchanged.
- **A passkey is renamed in its row** (#436): **Rename** turns the passkey's name into its field, with **Save** and
  **Cancel** beside it, where it used to open a field under the row. Still no script; the form, its address and its
  field are unchanged.
- **The consent and device pages wear the new design** (#412). The consent screen asks "Allow Acme Reports to access
  your account?", says who is signed in, and lists what the application will be able to do, each permission's value
  and API beneath its words; **Don't allow** comes first and **Allow** last, side by side. For an application nobody
  vetted, the warning is a notice above the list and **Allow** is no longer the primary button. The device review asks
  "Allow Lobby TV?", names the code and the account, and warns before the list that anyone holding the code could be
  asking; the answer names the application ("Lobby TV is connected"). A script that drives these pages may need a
  look: the headings changed, and "Don't allow" now precedes "Allow" (the forms, field names and `decision` values
  are unchanged).
- **Every sign-in page's footer names the sign-in host** (#425): "Secured by Clavia · auth.example.com", the host
  being `auth.` and `CLAVIA_ROOT_DOMAIN`, whatever host the request named.
- **The consent and device pages word the `profile` scope as "See your profile: your name, picture and language"**
  (#427), where they said "locale". What the scope releases is unchanged; a script matching the English text may need
  a look.
- **The two-factor and passkey pages wear the new design** (#411). The second step puts **Use my passkey** first and
  the six-digit code after "or use your authenticator app"; the recovery screen is "Use a recovery code", with the way
  back and what to do when no code is left. The two-factor settings show passkeys and the authenticator app as two
  cards, each with its state, then the recovery codes left. Recovery codes shown once are "Save your recovery codes",
  with **Copy all**, **Download as a file** and a box to tick ("I have saved them somewhere safe") before
  **Continue to Acme Reports** or **Done**. The passkey list says "Your passkeys", renames behind **Rename** and removes
  with **Remove**; a required passkey's page says "Acme Reports needs a passkey"; an offered one says when it is
  offered again (`CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`). A script that drives these pages may need a look: the headings
  and button words changed, and the recovery codes' form now needs its box ticked in a browser (the forms, field
  names, `state` and the server's checks are unchanged).
- **The account, emailed-sign-in, sign-out and error pages wear the new design** (#410), each one decision with one
  primary button. Choosing a new password says first, in a notice, that it signs the person out everywhere; the
  address confirmation asks "Is ada@example.com yours?" (**Yes, confirm my address**); a dead link says "This link
  no longer works" and leads back to sign in, with no error box. The code page is headed "Enter the code we emailed"
  and offers **Email me a sign-in link instead**, which mails a link to the same address for the same request; the
  page a link opens on asks "Sign in as ada@example.com?" and names the application when an operator registered it;
  "Check your email" says how long a link works. A refused sign-in sets the developers' detail apart, under "For the
  application's developers", as `error: description`; the internal error is "Something went wrong on our side", its
  reference under what to do with it. A script that drives these pages may need a look: the headings and buttons'
  words changed (the forms, field names, `csrf_token`, `state` and `token` are unchanged).

### Fixed

- **The emailed-code page and the page a sign-in link opens on wear the application's look** (#438): its name, logo
  and colour, as the login page does, and the languages the application asked for (`ui_locales`). An application
  nobody vetted still shows none of its look, and a spent link shows nothing of the application.
- **The authenticator app's QR code scans in dark mode too** (#434). It followed the page's colours, so a dark page drew
  it light on dark, which some authenticator apps cannot read. It is now black on white in both schemes, with the quiet
  zone the QR standard asks for, and screen readers name it in the page's language rather than always in English.
- **An application's accent colour no longer makes unreadable links** on its sign-in pages. The links and the "on"
  status took the accent as it was, whatever the scheme, so a dark brand colour gave dark links on the dark card
  (`#1f2a44`: 1.2:1) and a pale one pale links on the white card (`#ffd166`: 1.4:1). They now take the accent only
  in the scheme where it reaches WCAG's 4.5:1 against the card, and the pages' own link colour in the other. The
  buttons keep the accent. No colour reaches 4.5:1 on both cards, so one scheme always shows the pages' link colour.

## [0.14.0] - 2026-12-14

**When a password was set, and a sign-in page with one address field.** The Management API says when each
account's password was last chosen. The sign-in page asks for the address once for every way in, names the
application in its heading, and wears the same design as the dashboard.

**Upgrading from 0.13**:
- **Migration `0067`** runs on start: when each account's password was set, filled from the audit trail where it
  says so (below).
- **The dashboard defaults to 0.14.0** (`CLAVIA_DASHBOARD_VERSION`, the chart's `dashboard.image.tag` back to its
  `appVersion`), released beside this one.
- **A script that drives the sign-in page** may need a look: the emailed-code button reads "Email me a sign-in
  code", the reset link "Forgot it?", and the code and link buttons submit the password form. The "Email" and
  "Password" labels and the "Sign in" button are unchanged.

### Added

- **When an account's password was set** (#416): a user in the Management API carries `password_changed_at`, the last
  time its password was chosen at sign-up, given by an operator, reset through a link, or brought by an import (the
  import's own time). Hashing the same password again at sign-in does not move it, and removing the password clears
  it. `null` without a password, and when it is not known.
  - **Migration `0067`** runs on start: the column, filled for existing accounts from the audit trail where it says
    when their password was last set (a sign-up, an operator's change with a password, a reset). An account created
    with a password by an operator or an import, or whose events were purged, stays `null`: unknown, never guessed.
  - A user export does not carry it: an exported account has no password where it lands.

### Changed

- **One address field on the sign-in page** (#409): the password form's address is the one every way in uses. Below
  it, "Sign in" is the one primary button; the passkey, "Email me a sign-in code", "Email me a sign-in link" and the
  other providers follow as secondary buttons, and the emailed code and link submit the address already typed, with
  no script. Without a password the emailed code is the form's own, and its primary button. "Forgot it?" sits on
  the Password label's line. The emailed sign-in never reads a password typed beside the address.
- **The application named in the sign-in heading** (#409): "Sign in to Acme Reports" ("Se connecter à …"), when the
  page wears the application's branding, so an unvetted application is never named. Without one the heading stays
  "Sign in".
- **The sign-in pages on the Clavia design system** (#407): the dashboard's colours, type sizes, radii and
  shadows, light and dark, a 400 px card, 44 px fields and buttons, and a full-width card under 420 px. An
  application's accent still paints the primary button, and its links on a branded page. The danger button is now
  white on #B42318 in both schemes. Markup, class names and wording are unchanged; system fonts only.
- **The deploy kits default to dashboard 0.14.0**: the Compose kit (`CLAVIA_DASHBOARD_VERSION`) and the chart
  (`dashboard.image.tag`, empty for its `appVersion`). Between releases the kits named dashboard 0.13.1, which shows
  Clavia 0.13.0's encrypted requests.

### Fixed

- **The Management API's document names the encryption keys' audit events** (#418): `encryption_key.created` and
  `encryption_key.rotated` among an audit event's types, and `encryption_key` among its target types. Clavia has
  recorded them since 0.13.0, but the document left them out, so `GET /api/v1/audit-events` answered events its own
  contract refused, and `?target_type=encryption_key` was a `400`.

## [0.13.0] - 2026-12-13

**Encrypted authorization requests (JWE, RFC 9101 §6.1)**
([design](docs/design/encrypted-request-objects.md)). A client can now encrypt its signed authorization request to
this server, pushed or sent straight to the authorization endpoint, so that only this server reads it, the
browser's address bar included. The server publishes encryption keys in its JWKS beside its signing keys, keeps them
in PostgreSQL or in the KMS that holds its signing key, and rotates them apart from the signing keys.

**Upgrading from 0.12**:
- **Migration `0065`** runs on start: the encryption keys' table, empty. Nothing is published until
  `bin/clavia encryption-keys:generate` runs.
- **Migration `0066`** runs on start: what a client encrypts its request objects with. Every existing client has
  nothing declared, and nothing changes for it.
- **Nothing is encrypted until there is a key.** With `postgres`, run `bin/clavia encryption-keys:generate` once;
  with a KMS, set `CLAVIA_ENCRYPTION_KEY_REF` (`docs/PRODUCTION.md` §4). Until then the JWKS publishes no encryption
  key and every client goes on as before.
- **The dashboard defaults to 0.13.0** (`CLAVIA_DASHBOARD_VERSION`), released beside this one.

### Added

- **Encryption keys** (#395, `docs/design/encrypted-request-objects.md`), the first step towards encrypted request
  objects (JWE, RFC 9101 §6.1, #380): RSA 3072 keys a client encrypts to with RSA-OAEP-256, published in the JWKS after
  the signing keys with `use: enc` (the active key, then the next), rotated **next → active → retired** apart from the
  signing keys, a retired key decrypting for `CLAVIA_ENCRYPTION_KEY_GRACE_DAYS` (1–90, 7) after it leaves the JWKS.
  `bin/clavia encryption-keys:generate [--next]`, `encryption-keys:rotate`, `encryption-keys:list`, and the Management
  API's `GET /api/v1/encryption-keys`, `POST …/rotate` and `POST …/next` (`read:signing_keys`, `create:signing_keys`;
  `409` with a remote backend). Recorded as `encryption_key.created` and `encryption_key.rotated`. With `postgres`,
  sealed with `CLAVIA_SECRET_ENCRYPTION_KEY`.
- **Encryption keys in a KMS** (#396): with `aws-kms`, `gcp-kms` or `azure-key-vault`, `CLAVIA_ENCRYPTION_KEY_REF`
  names an RSA key of the same provider made to decrypt with OAEP over SHA-256, and `CLAVIA_ENCRYPTION_NEXT_KEY_REF`
  and `CLAVIA_ENCRYPTION_RETIRED_KEY_REFS` its rotation; each is held to the provider's form at boot (an alias stops
  the server). The key never leaves the provider, which decrypts one content key at a time. Unset, a KMS deployment
  publishes no encryption key, as before. `docs/PRODUCTION.md` lists what each provider's key needs.
- **Encrypted request objects** (#397, RFC 9101 §6.1): a client may encrypt its signed request object to one of
  those keys and send it as `request`, pushed to `/oauth2/par` or by value to `/oauth2/authorize`, so that only this
  server reads it. `RSA-OAEP-256` with `A256GCM`, `A128GCM`, `A256CBC-HS512` or `A128CBC-HS256`, named by discovery
  (`request_object_encryption_alg_values_supported`, `request_object_encryption_enc_values_supported`); never
  `RSA1_5`, `dir` or `zip`. It must be signed inside, and is then read as a signed object. Every failure is one
  `invalid_request_object`; one refused once opened counts against the address, on a counter of its own as strict as
  the sign-in's (`CLAVIA_LOGIN_MAX_ATTEMPTS`), past which an address's encrypted objects are refused unread. `seed-dev` makes the
  encryption keys too. The guide *Getting a token* says how to encrypt one.
- **What a client encrypts with** (#398, OpenID Connect Dynamic Client Registration §2):
  `request_object_encryption_alg` and `request_object_encryption_enc` on a client, in the Management API and in
  dynamic registration under either policy. A client that declares them is refused an encrypted request object using
  anything else; `enc` goes only with `alg` (`422` at `/request_object_encryption_enc`, `invalid_client_metadata` at
  registration), and `alg` alone means `A128CBC-HS256`, the registration's default.

### Security

- **laminas/laminas-diactoros 3.10.1** (GHSA-j3w3-jvjp-wgcf, medium): a CR or LF in a URI's host could reach the
  `Host` header of a request built from it. No path in Clavia builds a host from what a client sends (outbound URLs
  are parsed and checked first, the server's own hosts come from its settings), and the dependency is updated anyway.

## [0.12.0] - 2026-12-13

**Signed authorization requests (JAR, RFC 9101)**
([design](docs/design/signed-authorization-requests.md)), and **webhooks that are delivered**. A client can now sign
its authorization requests with a key it registered or publishes, push them or send them straight to the
authorization endpoint, and be required to: what it asked for is provably its own. And the webhook sender, which
failed every delivery wherever private addresses are refused since webhooks shipped in 0.3.0, now delivers.

**Upgrading from 0.11**:
- **Webhooks start being delivered.** In production (`CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES` off) every delivery
  since 0.3.0 failed as `connection` and was retried, then abandoned after its eighth attempt. Deliveries still
  pending are sent on the next `webhooks:deliver`; abandoned ones are not sent again. An endpoint the worker switched
  off for failing (`disabled_reason: failing`) stays off until an operator switches it on.
- **Migrations `0063` and `0064`** run on start: the client's public keys (`jwks`) or where it publishes them
  (`jwks_uri`), `request_object_signing_alg` and `require_signed_request_object`. Every existing client has none,
  and nothing changes for it.
- **The dashboard defaults to 0.12.0** (`CLAVIA_DASHBOARD_VERSION`), released beside this one.

### Added

- **Client keys** (#381, `docs/design/signed-authorization-requests.md`), the first step towards signed
  authorization requests (JAR, RFC 9101, #378). A client registers the public keys that will verify what it signs:
  `jwks` on `POST`, `PATCH` and `GET /api/v1/clients` (RSA of 2048 to 8192 bits, EC on P-256, OKP on Ed25519, one to
  ten keys, 16 KiB), with `request_object_signing_alg` to pin one algorithm (ES256, Ed25519, EdDSA or RS256). A key
  carrying a private member is refused, not stripped, and each key refused is a `422` pointing at it. Signed requests
  themselves follow.
- **Signed authorization requests at the PAR endpoint** (#382). A client with keys may push its authorization
  request as one signed JWT (`request`, RFC 9101, RFC 9126 §3): its claims alone are the request, verified with the
  client's keys (ES256, Ed25519, EdDSA or RS256; never `none`, a MAC or PS256), with `iss` and `client_id` the
  client, `aud` the issuer, and `nbf` and `exp` no more than an hour apart. Anything wrong is one
  `invalid_request_object`; the log says why. `require_signed_request_object` now works: such a client is refused
  any unsigned request, at `/oauth2/par` and `/oauth2/authorize`, but keeps a signed request it resumes after
  signing in. Discovery names `request_object_signing_alg_values_supported` and `require_signed_request_object`.
- **Signed authorization requests by value** (#383). The same signed JWT can be sent straight to
  `/oauth2/authorize` as `request` (RFC 9101 §5.1, OpenID Connect Core §6.1), for an application that does not push.
  Its parameters alone are the request; it is held by reference through sign-in, consent and step-up, so it keeps
  its signature; and one that does not stand is an error page, never a redirect. A client required to push is still
  refused one. Discovery now says `request_parameter_supported: true`. The conformance suite's two request object
  modules send only unsigned objects, which Clavia never accepts (`none` is not among the algorithms), so both are
  now skipped; `oidcc-ensure-request-object-with-redirect-uri` was for review before.
- **Client keys at a URL** (#384). Instead of registering its keys, a client can name where it publishes them,
  `jwks_uri` (RFC 7591 §2; never with `jwks`, so setting one removes the other), and rotate them by changing what
  the URL serves. The URL is held to the outbound URL policy when it is registered and at every fetch; what it serves
  (at most 64 KiB) is held to the same rules as registered keys. It is read when first needed, kept an hour, read
  again when a request names a key it lacks (at most once a minute per URL), and the last keys read stand in while it
  fails.
- **Keys in dynamic registration** (#385). A client registering itself (RFC 7591) can register `jwks`,
  `request_object_signing_alg` and `require_signed_request_object` under the Management API's rules, whoever let it in;
  `jwks_uri` needs an initial access token, since it makes this server fetch a URL. The answers echo them, and an RFC
  7592 update replaces them.

### Fixed

- **Webhook deliveries, and outbound downloads, are pinned and bounded** (#390). The webhook sender's client
  streamed responses, which Guzzle serves with a handler that cannot pin the addresses the outbound policy checked,
  and refuses the pinning outright: wherever private addresses are refused (production), every delivery failed as
  unreachable. Every outbound client is now cURL, pinned, never streamed, never decompressing (a small compressed answer
  cannot expand past the bound), and aborts a transfer past 1 MiB; and what
  is fetched from an address an operator or a client gave (SAML metadata, OpenID Connect discovery, an upstream
  provider's key set and answers, a client's key set) is read only up to its own bound, a larger declared length
  refused unread. A provider's answers had no bound at all, and now have 256 KiB.
- **A self-registered client's update kept the operator's settings, as documented** (#385): an RFC 7592 `PUT` no
  longer drops the `accent_color` and `initiate_login_uri` an operator gave the client.

## [0.11.0] - 2026-12-12

**Signing key rotation: a next key, and revocation**
([design](docs/design/signing-key-rotation.md)). A rotation no longer surprises relying parties that pin keys or
certificates: the key it promotes has been in the JWKS, with its certificate, since it was made. And a key that may be
compromised can now be withdrawn at once, with everything Clavia recorded that it signed.

**Upgrading from 0.10**:
- **Migrations `0061` and `0062`** run on start: the `next` and `revoked` places and their dates on the signing keys,
  and the signing key's `kid` on JWT access tokens (those issued before are found by the key's active window). No
  token changes.
- **A new Management API scope, `delete:signing_keys`.** Run `bin/clavia management-api:register`, then give it to
  the administrators' role, before anyone revokes a key. The dashboard asks for every scope, so register it before
  deploying a dashboard built on this contract.
- **Publish a next key.** A server upgraded with an active key has none, and nothing makes one on its own: run
  `bin/clavia keys:generate --next` (or `POST /api/v1/signing-keys/next`) ahead of your next rotation, or that rotation
  switches to a fresh key at once, as rotations did before, and makes one. With a KMS, name it in
  `CLAVIA_SIGNING_NEXT_KEY_REF` (`docs/PRODUCTION.md` §4).
- **The dashboard defaults to 0.11.0** (`CLAVIA_DASHBOARD_VERSION`), released beside this one.

### Added

- **A next signing key, published before it signs** (#369, `docs/design/signing-key-rotation.md`). The `postgres`
  backend keeps a next key beside the active one: in the JWKS, with its certificate, so relying parties that pin keys
  or certificates can add it ahead of time, but never used to sign a token. A rotation promotes it, retires the active
  key as before, and makes a new next key. The JWKS lists the active key, the next key, then the retired ones;
  `GET /api/v1/signing-keys` lists the next key first, with `status: next` and a new `activated_at`, and the
  rotation's answer names the new `next` key. `POST /api/v1/signing-keys/next` (`create:signing_keys`) and
  `bin/clavia keys:generate --next` make one for a server that has none.
- **A next signing key for the remote backends** (#370): `CLAVIA_SIGNING_NEXT_KEY_REF` names the next key version
  at AWS KMS, Google Cloud KMS, Azure Key Vault or a custom backend. It is published after the active key, with its
  certificate (the server's role needs `kms:Sign` on it for that), and signs no token until you promote it by making
  it `CLAVIA_SIGNING_KEY_REF` (`docs/PRODUCTION.md` §4). It is checked at boot like the active key, an alias refused,
  and refused with the `postgres` backend.
- **Revoking a signing key** (#371). A key that may be compromised can be withdrawn at once rather than at the end of
  its grace: it leaves the JWKS straight away, is never published again, and every JWT access token it signed is
  refused by introspection, userinfo and the Management API, as is an `id_token_hint` it signed. **Rotate and revoke**
  (`POST /api/v1/signing-keys/rotate` with `{"revoke": true}`, `bin/clavia keys:rotate --revoke`) puts a fresh key in
  place, never the next key, which the same compromise would have exposed, and revokes the active and next keys;
  `POST /api/v1/signing-keys/{kid}/revoke` (`bin/clavia keys:revoke <kid>`) revokes a retired key. Both need the new
  scope `delete:signing_keys`. Keys show `status: revoked` and `revoked_at`, and `signing_key.revoked` is recorded.
  Relying parties that cached the JWKS keep a revoked key until their copy expires (an hour); sessions and refresh
  tokens carry on, their next tokens signed by the new key.

## [0.10.0] - 2026-12-12

**A certificate for each token signing key.** Relying parties and gateways that verify tokens with an X.509
certificate rather than a JWK can now be given one: every signing key has a self-signed certificate, in the
JWKS and on the Management API, built through the signing backend, KMS keys included.

**Upgrading from 0.9**:
- **Migration `0060`** runs on start: a table for the certificates. Nothing else changes: no setting, no
  Management API scope, no token.
- **The active key is certified the first time the JWKS is served.** With a KMS that is one `kms:Sign` call
  more per key, once. A key already retired gets no certificate (it can no longer sign one) and is published
  without `x5c` until its tokens expire.
- **The dashboard defaults to 0.10.0** (`CLAVIA_DASHBOARD_VERSION`), released beside this one.

### Added

- **A certificate for each token signing key** (#364). The JWKS carries it as `x5c`, with `x5t#S256`
  (RFC 7517 §4.7, §4.9); `GET /api/v1/signing-keys` lists it as `certificate` (DER, base64) with
  `certificate_sha1`, `certificate_sha256` and `certificate_valid_until`, and so does the rotation's answer.
  It is built the first time it is needed while the key signs, and never changes afterwards, so a relying
  party that pinned it keeps finding it. `CN=<issuer host>`, ten years of validity.

## [0.9.0] - 2026-12-12

**User grants: which applications may act for people on an API, and how far**
([design](docs/design/user-grants.md)). Roles say what a person may do at an API; a user grant now says which
applications may ask for that person's token there, and caps what each carries. An API opts in by switching its
`user_access` to `granted`; until then nothing changes. Grants and the policy are written on the Management API by a
person, or from the shell, the server's own APIs from the shell only, and taking access away takes effect at once
for the tokens the server can recall.

**Upgrading from 0.8**:
- **Migration `0059`** runs on start. Every existing grant becomes a client grant, and every API, the system
  ones included, admits every application (`all`): **no token changes** until you switch an API.
- **No new Management API scope**: user grants use `read:client_grants` and `update:client_grants`.
- **To opt an API in, grant first, then switch.** Give each application that should act for people on the API
  a user grant (`PUT …/user-grants/{resource_server_id}`, or `clients:grant --for-people`), then set
  `user_access` to `granted`. The switch revokes the tokens of every application without one.
- **The dashboard defaults to 0.9.0** (`CLAVIA_DASHBOARD_VERSION`), released beside this one. Showing user grants
  and the policy there needs `@clavia-auth/core` built from this contract, and follows.
- **The server's own APIs stay `all`.** To let only the dashboard act for operators on the Management API, see
  `docs/PRODUCTION.md` (*Before you go live*).

### Added

- **User grants: which applications may act for people on an API, and how far**
  ([design](docs/design/user-grants.md), #350). A client grant now has a subject type: `client`, a machine
  as itself, as before, or `user`, what an application may carry when it acts for a person. An API's new
  `user_access` policy says whether every application may act for people there (`all`, the default and how
  every API behaved until now) or only the ones holding a user grant (`granted`), each up to its grant, on top
  of the person's roles and consent.
  - **Checked when a person's token is asked for** (#353): at the authorization endpoint, `/oauth2/par` and
    `/oauth2/device/code`, an application without a user grant on a `granted` API is refused with
    `access_denied` before anyone is asked to sign in, and one asking beyond its grant with `invalid_scope`.
  - **Checked whenever one is minted** (#352): from a code, a device code or a refresh token, a grant removed
    since is `invalid_grant`, and a narrowed one narrows the token.
  - **On the Management API** (#354): `GET` on `/clients/{client_id}/user-grants` and
    `/resource-servers/{resource_server_id}/user-grants`, `PUT` and `DELETE` on
    `/clients/{client_id}/user-grants/{resource_server_id}`, with the client grants' scopes and rules (a
    person only, never a system API); `subject_type` on every grant; `user_access` on an API, which creating
    and updating one accept. `client.granted` and `client.grant_revoked` carry `subject_type`.
  - **From the shell** (#354): `clients:grant --for-people` and `apis:user-access <identifier> all|granted`,
    system APIs included.
  - **Taking access away takes effect now**: narrowing or removing a user grant on a `granted` API, or
    switching an API to `granted`, revokes the tokens held there for people that no longer stand. Refresh
    tokens are kept, and narrowed or refused at their next use.

## [0.8.0] - 2026-12-12

**Client grants on the Management API** ([design](docs/design/client-grants.md)): which machine applications may
call which APIs can now be read, from either side, and changed by a person, without a shell. No machine's own token
can widen its own access, and the server's own APIs are still granted from the shell only. Narrowing or removing a
grant takes effect at once for the tokens the server can recall. The dashboard 0.8.0 ships beside it, with 0.7's
passkey policies and open registration in its settings. Five dependencies with security advisories are updated,
two of them on the passkey and SAML paths.

**Upgrading from 0.7**:
- **Migration `0058`** runs on start, as always. It adds a column to `client_grants`; no grant changes.
- **Run `bin/clavia management-api:register`** for the two new Management API scopes, `read:client_grants` and
  `update:client_grants`, then give them to your administrators' role (`bin/clavia roles:create Administrator`
  adds what the role lacks). The dashboard 0.8.0 doesn't ask for them yet; the dashboard that shows client grants
  will, and a Clavia without them refuses its sign-in (`invalid_scope`), so register them first.
- **`clients:grant` now revokes** the client's tokens on that API when it narrows a grant. A script that narrows a
  grant and keeps using a token it took before will be refused, and should ask for a new one.

### Added

- **Client grants on the Management API, to read** (#338, `docs/design/client-grants.md`): what a machine client
  may ask each API for, from either side: `GET /api/v1/clients/{client_id}/grants` and
  `GET /api/v1/resource-servers/{resource_server_id}/grants`, under a new scope, `read:client_grants`. Each grant
  names its API's audience, whether it is a system API, the scopes recorded and those a token can carry now, and
  when it was last written (`updated_at`, migration `0058`).
- **Client grants on the Management API, to write** (#339): `PUT` and `DELETE
  /api/v1/clients/{client_id}/grants/{resource_server_id}`, under a new scope, `update:client_grants`, for a person
  only: a machine client's own token is refused (`403`) whatever its scopes, so no token can widen its own access. A
  system API is still granted from the shell only (`409`). Narrowing or removing a grant revokes the tokens the
  client holds on that API, from the shell too, a token being issued at that moment included (#343); a JWT stays
  good where a resource server checks it alone. Audited as `client.granted` (with `previous_scope`) and a new event
  type, `client.grant_revoked`.

### Security

- **Dependencies with security advisories** (#346), updated: `spomky-labs/cbor-php` 3.5.0, which a few kilobytes of
  a passkey's attestation could make exhaust memory; `simplesamlphp/xml-common` 2.8.4, which could read a signed
  QName differently from what was signed, on the SAML path; `web-auth/webauthn-lib` 5.3.18 (an attestation chain
  sent as a CBOR map); `laminas/laminas-stratigility` 4.4.1 (a path-segregated pipe bypassed by percent-encoding,
  which Clavia's pipeline does not use); and `guzzlehttp/guzzle` 8.7.0 (two low advisories).

## [0.7.0] - 2026-12-06

**Passkey policies** ([design](docs/design/passkey-policies.md)): an application or an API can ask for a passkey
(`mfa_policy: phishing_resistant`), a person can make one on the way, be offered one after signing in, and sign in
with passkeys only. **Open client registration** ([design](docs/design/open-client-registration.md)): software such
as an MCP client may register itself with no initial access token, held apart and bounded, once
`CLAVIA_CLIENT_REGISTRATION=open`. **`Ed25519` for DPoP proofs** (RFC 9864), with `EdDSA` deprecated. And
`login_hint`, `offline_access`, and any port on a native application's loopback redirect.

**Upgrading from 0.6**:
- **Migrations `0054` to `0057`** run on start, as always. They add columns and widen checks; no row changes.
- **Nothing is on until you turn it on**: open registration stays off until `CLAVIA_CLIENT_REGISTRATION=open`, no
  API accepts a self-registered client until it sets `allow_openly_registered_clients`, and no application asks for
  a passkey until its `mfa_policy` says so.
- **If you set `CLAVIA_SCOPES_SUPPORTED`**, add `offline_access` to it to accept that scope; the default has it.
- **A DPoP client signing with `EdDSA`** keeps working; it should move to `Ed25519` before 1.0.0 (see Deprecated).
- **The dashboard 0.7.0** runs on the SDKs; setting the new policies and switches from it comes with 0.8.
  Until then, the Management API sets them.

### Added

- **Open client registration** (#323, `docs/design/open-client-registration.md`): with
  `CLAVIA_CLIENT_REGISTRATION=open`, software may register a client with no initial access token, as MCP clients do.
  Such a client is held apart (no API unless it sets `allow_openly_registered_clients`, no branding, a warning on its
  consent screen, no back-channel logout URI) and bounded: per address (`CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS`,
  10 a day, an IPv6 /64 as one address), in total for clients never used (`CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED`,
  10,000, then `503`), and in time. A token still registers a vetted client, and a bad one is still refused. The
  Management API shows a client's `registration.access` and lists them with `?registration=open`. A new metric,
  `clavia_client_registrations_total{access, outcome}`. Registration counts per address now treat an IPv6 /64 as one.

- **Applications nobody vetted are deleted when nobody uses them** (#322): `clients:purge-unused` deletes a client that
  registered itself with no initial access token a day after it registered if it was never issued a token
  (`CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME`), and 45 days after its last token otherwise
  (`CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME`, refused when shorter than a refresh token's idle lifetime and a
  day). A client an initial access token let in is purged as before. The command now prints a count per pass.
  Migration `0057` adds `last_used_at`.

- **DPoP proofs may be signed with `Ed25519`** (#320, RFC 9864, `docs/design/dpop.md` §12): the fully specified name
  for the Ed25519 signature, beside `ES256` and `RS256`. Discovery's `dpop_signing_alg_values_supported` and the
  `DPoP` challenge's `algs` now list `ES256 Ed25519 EdDSA RS256`. A token bound under one Edwards name is used under
  the other with the same key. A new metric, `clavia_dpop_proofs_total{algorithm}`, counts the proofs accepted.
- **An API decides whether applications nobody vetted may hold its tokens** (#321, the first slice of open client
  registration, `docs/design/open-client-registration.md`). `allow_openly_registered_clients` (Management API, false by
  default, never on a system API) is checked when a code is asked for, redeemed and refreshed. An application that
  registered itself with no initial access token, which a later release lets happen, shows no branding on the sign-in
  pages, and its consent screen says nobody has checked it and where the browser will be sent. A self-registered
  application that renames itself or changes its redirect URIs through RFC 7592 is asked for consent again by everybody.
  Migration `0056` adds the two columns.

- **An application or an API can ask for a passkey** (#308, #309, `docs/design/passkey-policies.md`).
  `mfa_policy` takes a third value, `phishing_resistant`, beside `optional` and `required`: only a sign-in that
  used a passkey is let in (the `acr` `phr`), through the application or for a token of the API, the Management
  API included, which then challenges with `acr_values="phr"`. Somebody who holds a passkey is asked for it
  without signing in again; a recovery code never stands in for it. Setting it on a server with passkeys turned
  off is refused (`422` at `/mfa_policy`). Migration `0054` widens two checks and changes no row.

  **Somebody with no passkey makes one on the way**, so the policy locks nobody out the day it is turned on: a
  page says which application asks, and the request goes on once the passkey is made and used. Who may: a person
  who has just given every factor they hold (an authenticator app's code is asked first), or, with no second
  factor at all, a person whose address is verified. Nobody else: an account with no second factor and an
  unverified address is refused (`unmet_authentication_requirements`), so verify addresses before requiring
  passkeys of a pool that does not. Somebody who lost their passkey signs in with a recovery code and adds
  another from the page that asks for it.

- **A native application's loopback redirect takes any port** (#82, RFC 8252 §7.3): a public client's redirect URI
  registered on `http://127.0.0.1` or `http://[::1]` without a port now matches the same URI on whatever port the
  application listens on, so it no longer has to register every port it might use. Nothing else about the URI may
  differ, `localhost` by name is not concerned, and a confidential client's URIs still match exactly.
- **A pool, or the `email` connection, can offer a passkey after sign-in** (#310): with `offer_passkeys` on
  (Management API, off by default), a person who signed in without one is shown a page that offers to make a
  passkey, between signing in and consent, and may always say not now. Once per account every
  `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS` days (30), never with `prompt=none`, never at device approval, never to an
  account from another provider. Migration `0055` adds the column.

- **An account can sign in with passkeys only** (#311): a person who has just signed in with a passkey can
  remove their password from their passkeys page (`/auth/passkeys`), so there is nothing left to phish or to
  stuff. Only from a session that used a passkey and not the password, recently; never by an operator or a link.
  A password reset gives one back, and the passkey is still asked after it. Recorded as `user.password_removed`.

- **A passkey made on the way to an application is mailed to its owner** (#309): the notice an authenticator
  app set up on the way already sent, which a passkey did not. It is the one signal an owner gets if somebody
  holding their password made it. Sent to a verified address, outside the send limit, and never for a passkey
  added from the account's own pages.

- **The recovery codes can be copied or saved** (#299), on the one page that shows them. A person told these
  are the only copy they will get was left to select ten codes with the mouse; the page now has Copy and
  Download, from a module of the sign-in origin (`recovery-codes.js`). Both buttons are hidden until it runs,
  so a browser without script sees the page it saw before.

- **`login_hint` is accepted at the authorization endpoint** (#297, OpenID Connect Core §3.1.2.1). An application
  that already knows which address somebody will use can now say so, at `/oauth2/authorize` and at `/oauth2/par`,
  and the sign-in and sign-up forms start filled with it. It is a hint and nothing else: it identifies nobody,
  selects no connection, relieves no password, passkey or factor, and says nothing about whether that address has
  an account — the pages answer exactly as they did. What the person types always wins, only an address is used (at
  most 254 characters), and anything else is dropped rather than refused. A browser already signed in as somebody
  else than the hint names is asked to sign in, with the form filled, rather than answered as that somebody else
  (#304); with `prompt=none` that is `login_required`.

- **The `offline_access` scope is accepted** (#291, OpenID Connect Core §11). Asking for it used to fail with
  `invalid_scope`, though clients send it as a matter of course. It is now among the defaults of
  `CLAVIA_SCOPES_SUPPORTED`, so discovery advertises it, and a person is asked about it like any other scope. It
  changes nothing else: a refresh token is still granted to a client registered for `refresh_token`, whether or not
  the scope is asked. An operator who set `CLAVIA_SCOPES_SUPPORTED` keeps their own list and adds `offline_access`
  to it to accept the scope.

### Changed

- **A recovery code is no longer offered as a second factor** (#299). The second-factor screen used to propose
  one beside the real factor ("Enter the six-digit code from your app, or one of your recovery codes"), with one
  field taking either: a one-shot code kept on paper, presented as a peer of the authenticator in somebody's
  pocket. The screen now asks for the factor the person carries, and a quiet "Lost your device?" leads to
  `/auth/mfa?recovery=1`, the same challenge with the recovery-code field — the screen itself where a recovery
  code is all that is left to answer with. Nothing changed in what is accepted: the same POST, the same use
  case, the same single use.

- **`seed-dev` registers the Authorization API** where `CLAVIA_FGA_URL` names an engine (#295), as
  `management-api:register` does. A development deployment with fine-grained authorization on had nowhere to grant
  an API's own client until that command was run by hand, and nothing said so: the grant failed with
  `invalid_target`. Development only.
- **`seed-dev`'s machine client has a fixed id**, `clavia-dev-machine` (#293). It used to be generated, so every
  `make reset` handed out a new one and every development `.env` holding it was refused at the token endpoint with
  `invalid_client`. A development deployment seeded before this keeps working: the next `seed-dev` deletes the
  client registered under the old id and registers this one, with the same name and secret. Development only.
- **Introspection names a client acting as itself by its `sub`.** That `sub` is the client's own id, as the token's
  JWT already does (RFC 9068 §2.2), where it used to leave `sub` out. The SDKs spare such a token a route's step-up on
  that alone, without guessing from a missing claim, and a token is now named the same way in both forms
  (clavia-auth/clavia-php#15). A resource server that told machine tokens apart by the absence of `sub` compares
  `sub` with `client_id` instead.

### Deprecated

- **`EdDSA` for DPoP proofs** (#320): RFC 9864 deprecates the name for `Ed25519`. Clavia still accepts it from an
  Ed25519 key, and removes it in 1.0.0. `clavia_dpop_proofs_total{algorithm="EdDSA"}` tells whether a client still
  sends it.

## [0.6.1] - 2026-11-28

The image for arm64. Nothing needs doing on upgrade: no setting, no migration, no scope, and nothing
changes on amd64.

### Added

- **The image for arm64 too** (#257). `ghcr.io/clavia-auth/clavia` (each release, its `X.Y` and
  `latest`, and `:edge`) is one manifest list for `linux/amd64` and `linux/arm64`, so `docker pull`
  on an arm64 host (AWS Graviton, Ampere, Apple silicon) takes the native image. Both are built from
  the same commit, each natively on a runner of its own. Nothing changes on amd64. The dashboard's
  image follows at the same version (clavia-auth/clavia-dashboard#92).

## [0.6.0] - 2026-11-28

**Fine-grained authorization** (#133, [design](docs/design/fine-grained-authorization.md)): an API can
now ask Clavia who may do what to its own resources (AuthZEN 1.0, over OpenFGA), and Clavia keeps the
role memberships it knows in step. It is off until `CLAVIA_FGA_URL` names an OpenFGA, and nothing
changes for a deployment that does not set it, except the `400` described under Changed.

**Upgrading from 0.5**:
- **Migrations `0052` and `0053`** run on start, as always.
- **Schedule `bin/clavia fga:sync` every minute**, whether or not you use the feature. With Compose,
  take this release's `scheduler.sh`; with Helm, `helm upgrade` brings the CronJob.
- **Run `bin/clavia management-api:register`** for the new Management API scope,
  `read:relationships`, then give it to your administrators' role, **before upgrading the
  dashboard**: the dashboard 0.6.0 asks for that scope, and a Clavia without it refuses its sign-in
  (`invalid_scope`).
- **A client of the Management API** that treats `422` as "my request is wrong" must treat `400` the
  same way (see Changed). The dashboard does, 0.5 included.
- **To turn fine-grained authorization on**, follow `docs/PRODUCTION.md` §8.

### Added

- **OpenFGA beside Clavia** (#135, the first slice of fine-grained authorization, #133,
  [design](docs/design/fine-grained-authorization.md)). Clavia can now talk to OpenFGA, the decision
  engine that answers "may this person do this to that, now?" for your APIs. It runs beside Clavia, with
  its own database, and Clavia alone reaches it.
  - **Three settings**: `CLAVIA_FGA_URL` (unset by default, which keeps the feature off),
    `CLAVIA_FGA_API_KEY` (the preshared key OpenFGA starts with, 16 to 512 characters, required with
    the URL) and `CLAVIA_FGA_TIMEOUT` (2 seconds, 1 to 10). The URL is your own infrastructure, so a
    private address is accepted. `bin/clavia config` masks the key.
  - **Development**: `make up` also starts OpenFGA 1.22.1 and its own PostgreSQL. Its schema is
    migrated before it starts, its caches are off (every answer is strongly consistent), it requires
    the preshared key, and it publishes no port on the host.
  - **Production** (#248): the Compose kit runs OpenFGA the same way, but only when asked to, under
    the `fga` profile (`COMPOSE_PROFILES=fga`, with `CLAVIA_FGA_URL`, `CLAVIA_FGA_API_KEY` and
    `OPENFGA_POSTGRES_PASSWORD` in `.env`, all in `env.example`). The Helm chart doesn't run it, as it
    doesn't run PostgreSQL or Redis: set `env.CLAVIA_FGA_URL` and put the key in its Secret.
    `docs/PRODUCTION.md` §8 lists the OpenFGA settings Clavia relies on, the first-start steps
    (`management-api:register` registers the Authorization API) and how to back up and restore
    OpenFGA's database with Clavia's.

- **Fine-grained authorization on an API** (#136, part of #133,
  [design](docs/design/fine-grained-authorization.md) §5.1). `PUT
  /api/v1/resource-servers/{id}/authorization` (`update:resource_servers`) turns it on with an OpenFGA
  model (its JSON form, schema 1.1) and the clients that speak for the API. The API gets its own
  OpenFGA store, kept from then on, and a model that changes is written as a new version. `GET` shows
  the settings and the model. `DELETE` turns it off and keeps the store; `?confirm=delete` deletes the
  store and every relationship in it. Deleting an API deletes its store too. The API's clients then
  ask for decisions through the Authorization API (below).
  - **A model declares `type user`**. `user`, `client`, `role` and `group` are Clavia's: `user` and
    `client` have no relation, and `role` and `group` are exactly `define member: [user]`. Clavia
    alone will write their relationships.
  - **A speaking client** is a first-party machine client (`client_credentials`). It speaks for one
    API at most, and an API has at most twenty.
  - **The Authorization API** (`https://management.{domain}/access`) is a new system API, with the
    scopes `evaluate:access`, `search:access` and `write:relationships`. `management-api:register`
    registers it when `CLAVIA_FGA_URL` is set; grant a speaking client on it with `clients:grant`.
  - **Three audit event types**, also available to webhooks: `resource_server.authorization_enabled`,
    `resource_server.authorization_disabled` and `resource_server.authorization_model_written` (the
    model's id, never its content).
  - **Migration `0052`** adds the authorization columns to `resource_servers` and the
    `authorization_clients` table.

- **The identity feed** (#137, part of #133, [design](docs/design/fine-grained-authorization.md)
  §5.4). Clavia writes who holds each role (`role:<role id>#member@user:<user id>`) into the store of
  every API the role holds a permission on, and keeps it in step. A role given, taken or replaced, a
  role's permissions moved, or a person, an application or a role deleted, is queued in the
  transaction of the change and sent to OpenFGA just after the response. A person or an application
  deleted loses every relationship naming them, the API's own included.
  - **What fails is never lost**: it is sent again with a backoff (5 seconds, a minute, five minutes,
    then every ten minutes), and never given up. While `CLAVIA_FGA_URL` is unset, changes are kept for
    the APIs that have a store and sent once it is set again.
  - **`bin/clavia fga:sync`** sends what is waiting; **`bin/clavia fga:resync <api>`** rebuilds an
    API's role relationships from Clavia, when a store and Clavia have drifted.
  - **Migration `0053`** adds the `fga_outbox` table.
  - **Upgrading**: schedule `bin/clavia fga:sync` every minute. The production kit does: with
    Compose, take the release's `scheduler.sh`, which your copy of the kit mounts into the `scheduler`
    service; with Helm, the chart's `fga-sync` CronJob comes with `helm upgrade`. Without it, a role
    change that could not be sent at once is never sent again.

- **Relationships for APIs** (#139, part of #133, [design](docs/design/fine-grained-authorization.md)
  §5.3). An API keeps its resources' relationships through Clavia: `POST /access/v1/relationships`
  writes and deletes up to a hundred, all of them or none, and `GET /access/v1/relationships?object=`
  reads one object's back, a page at a time. Both need the new `write:relationships` scope, granted on
  the Authorization API to a client that speaks for the API.
  - **The Authorization API has a contract** (`docs/openapi/authorization-api.yaml`), which its front
    door checks every request against, as the Management API's does. It is published beside the other
    two references.
  - **Confined to the API's own types**: a relationship on one of Clavia's types (`user`, `client`,
    `role`, `group`) or on a type the model does not declare is `422`, and so is a person or an
    application Clavia does not know. OpenFGA's own refusal (written twice, deleted unwritten) is `422`
    with its error code alone.
  - **Clavia stores and logs nothing of an API's relationships**: they live in OpenFGA alone, and
    are not in the audit trail.

- **AuthZEN evaluation** (#138, part of #133, [design](docs/design/fine-grained-authorization.md)
  §5.2). An API's client asks whether a subject may act on a resource, now:
  `POST /access/v1/evaluation`, or up to fifty questions at once with `POST /access/v1/evaluations`,
  with the new `evaluate:access` scope, as AuthZEN 1.0 §6 and §7 describe. The answer is
  `{"decision": true}` or `false`; a `503`, when OpenFGA does not answer, is never a decision, and an
  API must treat it as a denial.
  - **A subject** is a person (`user`, the `sub` of their tokens) or an application (`client`, its
    client id). **A subject Clavia does not know, a deactivated account or a deleted application is
    denied before OpenFGA is asked**, whatever relationships remain.
  - **Clavia adds what it knows of the subject** as `context.clavia.subject`, for the model's
    conditions to read through a parameter `clavia` of type `map<any>`: a person's `id`,
    `connection`, `app_metadata`, `roles` (the names of their roles that hold a permission on this API
    only) and `mfa_enrolled`; an application's `id`, `type` and `first_party`. An API cannot send a
    `context.clavia` of its own (`400`), and the facts are never sent back.
  - **A condition that cannot be evaluated** (it reads an `app_metadata` key the person lacks) denies
    that question alone (`condition_failed`). Guard such conditions with `has()`.
  - **A batch** takes AuthZEN's three semantics: `execute_all` (the default), `deny_on_first_deny`
    and `permit_on_first_permit`. A question in it that cannot be asked is a denial with
    `context.error`, and the others are still answered.
  - **Denial reasons** (`no_relation`, `subject_inactive`, `unknown_type`, `condition_failed`) are
    given only to an API whose `denial_reasons` is on, never more than the kind.
  - **`GET /.well-known/authzen-configuration`** on `management.{domain}` is AuthZEN's metadata:
    public, cacheable for an hour, listing exactly the endpoints that exist. It is not there while
    `CLAVIA_FGA_URL` is unset.

- **AuthZEN search** (#140, part of #133, [design](docs/design/fine-grained-authorization.md) §5.5).
  An API's client asks who may act on a resource (`POST /access/v1/search/subject`), what a subject may
  act on (`/search/resource`) and what it may do to a resource (`/search/action`), with the new
  `search:access` scope, as AuthZEN 1.0 §8 describes. A search follows an evaluation's rules, and a
  subject Clavia does not know has no resources and no actions.
  - **Results are sorted by id, capped at 1,000** (OpenFGA's own maximum, given as
    `search_max_results` in the metadata), and paged with `page.limit` (1 to 1,000, 50 by default) and
    `page.token`. A token is good for the search that gave it only: change the search and it is `400`.
  - **A subject search leaves out** deactivated or unknown accounts and deleted applications, and any
    relationship whose condition reads Clavia's facts about the subject, since there is no subject yet
    to read them from. A condition that starts with `has(clavia.subject)` simply does not count there;
    an unguarded one makes OpenFGA refuse the whole listing, which then comes back empty, with
    `context.error` saying why.

- **An API's authorization, read by operators** (#242, part of #133,
  [design](docs/design/fine-grained-authorization.md) §5.6). Three Management API operations answer
  from the store of the API in the path, whether its authorization is on or off: `GET
  …/authorization/models` lists the model versions, newest first, with the one in force marked
  (`read:resource_servers`). `GET …/authorization/relationships?object=type:id` reads one object's
  relationships, and `POST …/authorization/evaluation` tries a decision with every check an API's own
  question goes through, a denial always saying which kind it is. Both need the new
  `read:relationships` scope.
  - **Upgrading**: run `management-api:register` so the Management API gets the new scope, then
    give it to your administrators' role. The dashboard asks for every scope its operator holds.

- **A guide to fine-grained authorization** (`docs/guides/fine-grained-authorization.md`, part of
  clavia-auth/clavia-dashboard#48), for the developer of an API: what the operator sets up (the model,
  the speaking client, its grant on the Authorization API), getting a token, asking for decisions one at
  a time or in a batch, the three searches, writing and reading relationships, the facts Clavia adds to
  the context, and why a `503` is a denial. Published with the other guides.

### Changed

- **A request the contract refuses is `400`, not `422`** (#239), on the Management API (`/api/v1`) and
  the Authorization API (`/access/v1`). An unknown field, a wrong type, a value out of range or a
  parameter an operation does not take is a request built wrong (RFC 9110 §15.5.1): the same RFC 9457
  problem document, `"title": "Bad Request"`, with every violation in `errors`. `422` now means a
  well-formed request a rule refuses (an unknown permission, a breached password, a reserved claim
  name), with `"detail": "The request is well formed, but a rule refuses it."`. **A client that reads
  `422` as "my fields are wrong" must read `400` too**; the dashboard already does
  (clavia-dashboard#85). A malformed audit-event filter (`type`, `since`, `until`, `target_*`) is `400`
  as well, and no longer repeats the value at fault. SCIM and the authorization server's endpoints are
  unchanged.

## [0.5.1] - 2026-11-27

Sign-in pages that outlive their request, and small fixes to the pages and the guides. A sign-in page
left open past its request's hour no longer signs anybody in to nowhere: the person is sent back to the
application, or told to go back to it.

Nothing needs doing on upgrade beyond the migration (`0051`), which runs as before. To send people back
to an application rather than telling them to go back, register its sign-in start address
(`initiate_login_uri`) through the Management API. No new setting, no new scope.

### Added

- **An application's sign-in start address** (`initiate_login_uri`, #219, OpenID Connect Dynamic Client
  Registration §2). An operator registers it on a client through the Management API (an https URL). A
  person who signs in from a page whose request has expired (held for an hour) is then sent straight back
  to it, with `iss`, and the application starts a new request, instead of being told to go back. This
  server remembers which application a request was for, and nothing more, for 24 hours. A client that
  registers itself cannot set it. `seed-dev` registers the dashboard's (`/dashboard/auth/sign-in`).
- **Migration `0051`** adds the clients' `initiate_login_uri` column.
- **A theme switch on the guides** (#216): a button in the guide pages' bar switches between light and
  dark, and the API reference beside them follows the same choice. Without one, the pages follow the
  system as before.

### Fixed

- **A link under a sign-in form stands apart from it** (#217): "Back to sign in" on the forgot-password
  and check-your-inbox pages, "Already have an account?" on sign-up, and "Start again" on the
  passwordless pages now sit centred, with room above, like "Forgot your password?" on the login page,
  instead of against the button.
- **A sign-in whose request has expired signs nobody in** (#218). A sign-in page left open past the
  request's hour used to sign the person in anyway, to nowhere: they were shown "you are signed in" while
  the application never heard back, and the application's choice of connections was ignored. The login
  and sign-up pages for such a request now say it has expired and to go back to the application, and a
  password, passkey, sign-up, email code or link, or external sign-in submitted from one is refused
  before anything is checked or sent. A page opened with no request at all works as before.

## [0.5.0] - 2026-11-27

Operations and experience: a production deployment kit and Prometheus metrics, sign-in pages and mail
in the person's language (English and French), branding per application, and references and guides for
both APIs (`docs/PRODUCTION.md`, `docs/design/translated-sign-in-pages.md`,
`docs/design/authorization-server-openapi.md`, `docs/design/end-to-end-scenarios.md`).

Nothing needs doing on upgrade beyond the migration, which runs as before. Read Changed if a client of
yours matches error messages or reads `Content-Type` on an empty answer.

### Added

**Running it in production**

- **A production deployment kit** (#22): [`docs/PRODUCTION.md`](docs/PRODUCTION.md), a guide to hosts,
  TLS, secrets, signing keys, the first start (the dashboard's client and the first administrator),
  backups and upgrades; a Docker Compose file for one host ([`deploy/compose`](deploy/compose), with
  Caddy obtaining certificates, migrations before the application starts, and the scheduled commands
  run every minute and daily); and a Helm chart ([`deploy/helm/clavia`](deploy/helm/clavia): PHP-FPM
  and Caddy in each pod, migrations as a Job before every install and upgrade, the scheduled commands
  as CronJobs, an Ingress for both hosts, and the dashboard). One production Caddyfile serves both.
- **Prometheus metrics** (#23): tokens issued, sign-ins, sign-in refusals by reason, OAuth errors by
  code, mail sent and failed, and request latency by route, at `/metrics` on the internal listener
  (Caddy's port 8081, never `auth.*` or `management.*`), shared by every process through Redis. The Helm
  chart gains a metrics Service and an optional ServiceMonitor. A proxy of your own in front of PHP-FPM
  must answer `/metrics` with `404` on both hosts, and pass `CLAVIA_LISTENER=internal` only from an
  internal listener.
- **`ghcr.io/clavia-auth/clavia:edge`** (#204), with a `sha-<commit>` tag, built from every push to
  `main` for other projects' CI. It is not a release: run `X.Y.Z` anywhere that matters.

**Sign-in pages and mail in the person's language** (#24)

- **The sign-in pages in French and English** (#181, #182): the login and error pages, sign-up,
  verification and reset, the second factor and its settings, passkeys (their dates too), consent,
  device approval, passwordless, sign-out, and the SAML and external sign-in refusals. A page is in the
  language the person chose, then the one the application asked for, then the browser's
  (`Accept-Language`), among the offered ones, and says so in `<html lang>` and `Content-Language`. The
  standard OpenID Connect scopes are worded in the person's language; an API's permissions keep their
  operator's words. A refused password is worded from its reason, with the policy's bounds. Messages
  live in `translations/*.arb` (ICU MessageFormat): a translation is a file of data, kept complete by a
  test.
- **`ui_locales`** (#183, OpenID Connect Core §3.1.2.1): an application asking for a language gets it on
  every page of the sign-in it starts (login, second factor, step-up, enrolment, consent), pushed or not.
  A tag that is not offered or not well formed is passed over, never refused. Discovery names the
  languages offered (`ui_locales_supported`).
- **A language switcher** (#185) in every page's footer, beside the colour scheme: the person's choice
  (`POST /auth/language`, a `clavia_language` cookie for a year) outranks the application's and the
  browser's.
- **The mail in French and English** (#184): verification, reset, invitation, the taken-address notice,
  the second-factor notice and the passwordless code and link are in the language of the page the
  person used, and an operator's `POST /api/v1/users/{id}/password-reset` in the account's profile
  `locale` (else the default language).

**Branding per application** (#25)

- An application's **logo, name and accent colour** on the sign-in pages of its requests. Set through
  the Management API: `accent_color` on a client, and `GET | PUT | DELETE /api/v1/clients/{client_id}/logo`
  (PNG, JPEG or WebP, 16 to 1024 pixels a side, at most 256 KiB; never SVG). The pages load both from the
  sign-in origin, so their security policy is unchanged. The dashboard sets them from an application's
  Branding tab.

**References and guides**

- **A reference for the authorization server** (#93), beside the Management API's: every endpoint an
  application or an API calls on `auth.{domain}` (token, PAR, introspection, revocation, device code,
  registration, userinfo, the JWKS, discovery, authorize and end session), its parameters, answers and
  refusals, in `docs/openapi/authorization-server.yaml`, checked against what the server answers.
- **Guides for the Management API** (#98), published with the reference: getting a token (a machine
  client, or a person signing in), scopes and roles, errors and stepping up, paging and search,
  DPoP-bound tokens, and registering clients with an initial access token. Each release keeps its own.

**Tested as deployed**

- **End-to-end scenarios** (#39) against the production topology (Caddy with the production Caddyfile,
  PHP-FPM, PostgreSQL, Redis, mail through SMTP, the dashboard), on every pull request: host separation,
  security headers, sign-in with PKCE, refresh rotation and replay, the device flow, introspection,
  revocation and throttling, and the mail links. The OpenID Foundation conformance plans run **nightly**
  against the same stack and are compared module by module with a recorded baseline
  (`conformance/README.md`).

**New settings, migrations and commands**

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_LANGUAGES` | `en fr` | The languages offered, each with its catalogue; one without one refuses to start |
| `CLAVIA_DEFAULT_LANGUAGE` | `en` | The language when nothing else matches; must be offered |
| `CLAVIA_METRICS_ENABLED` | `true` | Prometheus metrics on the internal listener |

- Migration **`0050_client_branding`**: `oauth2_clients.accent_color` and the `client_logos` table.
- No new Management API scope, and no new scheduled command.

### Changed

- **A `409` names the kind of thing taken, never the value sent** (#177): "A role with this name already
  exists." rather than repeating the name, for roles, connections, APIs and accounts. A client matching
  the old words must match the status and the problem's `type` instead.
- **An answer with no content has no `Content-Type`** (#178): a `200` from revocation or a `204` used to
  say `text/html; charset=UTF-8`, which PHP added.
- **The Management API's client has two more fields**, `accent_color` and `logo_version` (null when
  unset); a client of the document that generates strict types regenerates them. The dashboard 0.5.0
  does.
- **Static files under `/auth/static/` are named with a digest of their content** (`auth.css?v=…`) and
  sent with `Cache-Control: no-cache` by both Caddyfiles. A proxy of your own should keep them
  revalidated.

### Security

- **`symfony/mailer` 8.1.12** (#212) fixes CVE-2026-133751 and CVE-2026-133755: a man in the middle could
  bypass a required TLS or inject replies right after STARTTLS. Clavia's SMTP transport requires STARTTLS,
  so both reached the session that carries verification, reset and sign-in links. `symfony/serializer`
  8.1.12, used by the passkey library, fixes two advisories no path of Clavia's takes.
- A logo is recognised by its content and never an SVG, which can carry script; it is served from the
  sign-in origin with `nosniff` and a policy that allows nothing. An application's colour is checked to
  six hexadecimal digits and reaches the pages as a stylesheet of their own origin: no inline style, no
  image or style from anywhere else.
- A pending consent's branding shows only to the person it was put to, so someone else's handle still
  gives the plain "expired" page.
- `ui_locales` and the language cookie only choose among the offered languages; neither reaches a file
  path or a page unfiltered.

### Fixed

- **The sign-in pages' static files are versioned** (`auth.css?v=…`, by content) and revalidated
  (`Cache-Control: no-cache` in both Caddyfiles): after an upgrade a browser no longer pairs the new
  pages with a stylesheet it cached before, which left the language switcher and the theme toggle
  unstyled. The switcher, the toggle, the links and the login form's spacing are restyled to match the
  dashboard.

- **The version reported** by `/healthz` and `bin/clavia --version` is the release's: 0.2.0 to 0.4.0
  reported `0.1.0`.
- **The image's files are readable by PHP-FPM's workers** whatever the permissions of the checkout it
  is built from. An image built from a checkout with private files answered every request with `500`;
  the published images, built from a fresh checkout, were not affected.

## [0.4.0] - 2026-11-25

Integrations: directories provisioning accounts through SCIM 2.0, enterprise sign-in through SAML 2.0,
webhooks for the audit trail, custom claims in tokens, and bulk jobs on the users
(`docs/design/scim-provisioning.md`, `docs/design/saml-connections.md`, `docs/design/webhooks.md`,
`docs/design/custom-claims.md`).

**Before upgrading, read Changed below: passwords and client secrets are now PBKDF2 hashes, and
bcrypt hashes no longer verify.**

### Added

**Directories: SCIM 2.0** (RFC 7643, RFC 7644)

- **Provisioning tokens** (#129): `/api/v1/provisioning-tokens` issues a token for one pool, OpenID
  Connect or SAML connection, shown once with the base URL to give the directory
  (`https://management.{domain}/scim/v2`). It lasts a year by default (two at most), is flagged
  `expiring_soon` thirty days before its end, and can be revoked. Its options: the attribute naming a
  person to an enterprise connection (`externalId` or `userName`), whether the directory's addresses
  are trusted (off by default), and whether a `DELETE` only deactivates (off by default). A wrong token
  is one `401`, and failed tokens are throttled per address like the machine endpoints.
- **Users** (#130, #131): a directory creates, reads, lists (filters on `userName`, `externalId`, `id`
  and `emails.value`), replaces, modifies (the `PATCH` forms Entra ID and Okta send) and deletes the
  accounts of its token's connection. Accounts have no password, and a password sent is refused.
  In an OpenID Connect or SAML connection, the account is linked ahead of the person's first sign-in,
  so that sign-in finds it. **Deactivating a leaver ends every session, with back-channel logout,
  and stops their tokens**, as an operator's deactivation does. Resources carry ETags, and
  `If-Match` is honoured.
- **Groups** (#132): `/scim/v2/Groups`. A role an operator marks **`provisionable`** is given to the
  members of the group named like it, and taken back when they leave or the group goes; a role also
  given by hand stays.
- **`require_provisioning`** on OpenID Connect and SAML connections (#130): only the people a
  directory provisioned sign in through it, and nobody else's account is created on the way.
- What a directory does is recorded with its token as the actor, a new actor kind, `provisioning`.

**Enterprise sign-in: SAML 2.0**

- **SAML connections** (#125): `POST /api/v1/connections` takes `strategy: saml` with the identity
  provider's metadata, as a document or a URL (Entra ID, Okta, ADFS and Keycloak read);
  `POST /api/v1/connections/{name}/refresh-metadata` reads the URL again. Each connection publishes
  this server's metadata at `GET /auth/saml/{connection}/metadata`.
- **Signing in** (#126): the login page offers each enabled SAML connection. A person is known by the
  connection and their subject, never by their address; an address is verified only when the
  connection trusts its identity provider for addresses (`email_trusted`). A second factor applies as
  after any sign-in, and a replayed assertion signs nobody in.
- **Signed requests and encrypted assertions** (#127): a connection signs its requests
  (`sign_requests`, on by default) and reads assertions encrypted to this server
  (`require_encryption` refuses plain ones). AES-CBC is refused unless the connection turns
  `require_gcm` off, for an identity provider such as ADFS that encrypts with it.
- **Service provider keys** (#123, #124): a signing key and an encryption key (RSA 3072), sealed in
  PostgreSQL, or kept in AWS KMS, Google Cloud KMS or Azure Key Vault, where they never leave the
  provider. `bin/clavia saml-keys:generate`, `saml-keys:rotate` (a next pair published, promoted after
  `CLAVIA_SAML_KEY_OVERLAP_DAYS`) and `saml-keys:list`; `GET /api/v1/saml-keys` and
  `POST /api/v1/saml-keys/rotate`. **Generate them before registering a SAML connection** that signs
  its requests or receives encrypted assertions.

**Webhooks**

- **Endpoints** (#118): `/api/v1/webhooks`, up to twenty https endpoints, each listening to audit
  event types or `*`, held to the outbound URL policy. The secret is generated, shown once and kept
  sealed; a rotation keeps the previous one signing for a day.
- **Delivery** (#119): every audit event an enabled endpoint subscribes to is queued in its own
  transaction and sent by **`bin/clavia webhooks:deliver`**, to run every minute: the event as
  `GET /api/v1/audit-events` shows it, signed per the Standard Webhooks specification, retried for
  about a day and a half, then abandoned.
- **Operating them** (#120): each endpoint's delivery log, a test event on demand, and endpoints failing
  for five days switched off until switched on again.

**Custom claims**

- **Application metadata** on accounts (#114): `app_metadata`, a JSON object only operators write,
  with a new scope, `update:users_app_metadata`.
- **On APIs** (#115): `claims`, up to twenty mappings read from the account (`email`,
  `email_verified`, `connection`, `profile.<field>`, `app_metadata.<path>`, `roles`) or a constant,
  in the API's JWT access tokens and in introspection.
- **On applications** (#116): `claims`, in the application's ID tokens, its userinfo answers, or both;
  first-party applications only.

**Bulk jobs on the users**

- **Import** (#19): `POST /api/v1/jobs/users-imports` queues an NDJSON file into one pool, at most
  10,000 lines and 5 MiB. A password hash is taken only as PBKDF2-HMAC-SHA-256, and an address
  already in the pool is refused, never updated.
- **Export** (#19): `POST /api/v1/jobs/users-exports` queues an export of one connection, in the shape
  an import takes, **never with a password hash**; `GET /api/v1/jobs/{job_id}/output` downloads it.
- **`bin/clavia jobs:run`**, to run every minute, runs the queued jobs.
- **`bin/clavia users:import-sqs <queue-url>`** (#108) imports accounts from an AWS SQS queue, one per
  message. It needs `aws/aws-sdk-php`.

**The Management API reference** is published to GitHub Pages for each release (#101), with a short
label for each operation and an example for each body and answer (#99, #100).

**Settings**

| Setting | Default | What it does |
|---|---|---|
| `CLAVIA_SAML_KEY_BACKEND` | `postgres` | Where the SAML service provider keys live: `postgres`, `aws-kms`, `gcp-kms` or `azure-key-vault` |
| `CLAVIA_SAML_SIGNING_KEY_REF` | none | With a KMS: the signing key's version (never an alias) |
| `CLAVIA_SAML_ENCRYPTION_KEY_REF` | none | With a KMS: the encryption key's version |
| `CLAVIA_SAML_NEXT_SIGNING_KEY_REF` | none | With a KMS: the next signing key, published ahead of a rotation |
| `CLAVIA_SAML_NEXT_ENCRYPTION_KEY_REF` | none | With a KMS: the next encryption key |
| `CLAVIA_SAML_RETIRED_ENCRYPTION_KEY_REFS` | none | With a KMS: encryption keys still tried after a rotation |
| `CLAVIA_SAML_KEY_OVERLAP_DAYS` | 14 | How long a next pair is published before it is promoted, and a retired one kept |

**Migrations**: `0036` to `0049`, applied by `bin/clavia db:migrate`. All of them add tables, columns,
indexes or checks; none rewrites existing data.

**Management API scopes**: `update:users_app_metadata`, `read:webhooks`, `create:webhooks`,
`update:webhooks`, `delete:webhooks`, `read:provisioning_tokens`, `create:provisioning_tokens` and
`delete:provisioning_tokens`. On an existing server, run `bin/clavia management-api:register` once
after upgrading, then give them to the roles (and the machine clients' grants, with `clients:grant`)
that should hold them: nobody holds a new scope until then.

**Scheduled commands**: run `bin/clavia jobs:run` and `bin/clavia webhooks:deliver` every minute.

### Changed

- **Passwords and client secrets are hashed with PBKDF2-HMAC-SHA-256** (#106), for FIPS 140 (NIST
  SP 800-132): 600,000 iterations, a 16-byte random salt each, derived through OpenSSL, so its FIPS
  provider does the work when the system runs in FIPS mode. **bcrypt hashes no longer verify**:
  every account must choose its password again (the reset link, or
  `POST /api/v1/users/{user_id}/password-reset`), and every confidential client needs a new secret
  (`POST /api/v1/clients/{client_id}/rotate-secret`, or a new `clients:create-m2m`). A password or a
  secret may now be up to 1,024 bytes, where bcrypt took 72, and a sign-in replaces a hash at another
  iteration count with one at today's.
- **Caddy routes `/scim/v2/*` on `management.*`** and refuses it on `auth.*` (#129), and leaves the
  caching of `/auth/saml/*/metadata` to the application (#125). A deployment with its own proxy must do
  the same: send `/scim/v2/*` to PHP as it does `/api/v1/*`.
- **The PHP image includes `bcmath`** (#122), which the SAML library needs. An image built from your own
  Dockerfile needs it too.
- **`CLAVIA_AZURE_FEDERATED_TOKEN_FILE` must be an absolute local path** (#104): a URL or a stream
  wrapper there now stops the server from starting.
- **New required fields in the Management API document**: an audit event's actor gains
  `provisioning_token_id`, and its kind `provisioning`; a user gains `app_metadata`; a client and an API
  gain `claims`; a connection gains `saml` and `require_provisioning`; a role gains `provisionable`.
  Clients that generate types from `docs/openapi/management-api.yaml` regenerate them.

### Security

- **No directory can make anyone an administrator of this server**: a provisionable role never holds a
  permission on a system API, refused by the role and by the database, and only provisionable roles are
  granted through groups.
- **A provisioning token reaches one connection.** Another connection's accounts and groups are not
  found, an address from a directory is verified only on the operator's word, and a token is shown
  once and stored as its digest.
- **SAML**: identity providers' certificates are pinned (RSA only, 1 to 3 per connection); content keys
  are unwrapped with RSA-OAEP only, never RSA PKCS#1 v1.5; AES-GCM is required unless a connection opts
  out; an assertion is accepted once; every failure gives the same page after the same steps, and
  failures of the response itself count toward the sign-in throttle.
- **Webhooks** go only to https URLs that pass the outbound URL policy at registration and at every
  delivery, connect to the addresses checked, follow no redirect, and never read the answer.
- An export never holds a password hash, a factor, a passkey or a session, and an import's input is
  let go when its job ends.

## [0.3.0] - 2026-11-23

Tokens and policies: JWT access tokens, authentication levels and step-up, MFA policies, pushed
authorization requests, DPoP, and dynamic client registration (`docs/design/mfa-policies.md`,
`docs/design/dpop.md`, `docs/design/dynamic-client-registration.md`).

### Added

**Tokens**

- **JWT access tokens** (RFC 9068), chosen per API with `access_token_format` (`opaque`, the
  default, or `jwt`) in the Management API. A JWT is `typ: at+jwt`, signed with the active key, and
  carries `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti` and `scope`, plus `auth_time` and
  `acr` for a person. An API that validates a JWT on its own accepts it until `exp`, so revocation
  cannot reach it there: the access token lifetime bounds a revoked JWT's life.
- **Authentication levels.** ID tokens, JWT access tokens and introspection carry `acr` (the PAPE
  multi-factor URI, or `phr` for a passkey) and `auth_time`, worked out from how the person signed
  in. A refresh family keeps its first sign-in. Discovery names `acr_values_supported`.
- **Signing keys in the Management API**: `GET /api/v1/signing-keys` (`read:signing_keys`) and
  `POST /api/v1/signing-keys/rotate` (`create:signing_keys`) do what `keys:list` and `keys:rotate`
  do, naming keys by `kid`, never by their material. With a remote signing backend both answer
  `409`.

**Policies and step-up**

- **`acr_values`** at the authorization endpoint (RFC 9470): a signed-in session that falls short
  steps up. `prompt=none` answers `interaction_required`; a person holding a factor that would do
  is asked for it; anyone else gets `unmet_authentication_requirements`.
- **MFA policies** per application and per API (`mfa_policy`: `optional`, the default, or
  `required`), at the authorization endpoint and at device approval. A person with no second
  factor and a verified address **enrols on the way**, then carries on with the request. New
  authorizations only: refresh tokens issued before keep working.
- **Step-up at the Management API**: when its own `mfa_policy` is `required`, a person's token
  from a one-factor sign-in is `401 insufficient_user_authentication`, with the `acr_values` to
  ask for. Machine tokens are not concerned. `seed-dev` turns it on.
- **Pushed authorization requests** (RFC 9126) at `POST /oauth2/par`: the client sends its request
  over the back channel and gets a `request_uri`, good for `CLAVIA_PAR_LIFETIME`. A client
  registered with `require_pushed_authorization_requests` must push. Discovery names the endpoint.
- **Breached passwords** (`CLAVIA_BREACHED_PASSWORD_CHECK`, off by default): a new password found
  in Have I Been Pwned's Pwned Passwords is refused, at sign-up, at a reset and through the
  Management API. Only five characters of its SHA-1 leave the server; when the service is down the
  password is let through and a warning logged.

**DPoP** (RFC 9449)

- **Sender-constrained tokens.** A token request carrying a `DPoP` proof gets tokens bound to the
  proof's key (`token_type: DPoP`, `cnf.jkt` in JWT access tokens and introspection). Proofs are
  ES256, EdDSA or RS256, checked against the method, this server's own URL, their age and the
  server's nonce, and accepted once each. Discovery names `dpop_signing_alg_values_supported`.
- **Bound codes and refresh tokens.** `dpop_jkt` at the authorization endpoint, or a `DPoP` proof
  at `/oauth2/par`, binds the code to a key; a public client's refresh tokens are bound to the key
  they started with.
- **Userinfo and the Management API** take a bound token as `Authorization: DPoP` with a fresh
  proof, and refuse it presented as a bearer token.
- **DPoP required per client** (`dpop_bound_access_tokens`, off by default): such a client is
  refused any token without a proof.

**Dynamic client registration** (RFC 7591, RFC 7592)

- **Initial access tokens**, issued by an operator (`POST /api/v1/initial-access-tokens` or
  `bin/clavia clients:registration-token`), listed and revoked. Each has a description, an expiry
  (a minute to ninety days, seven by default) and a number of uses (1 to 1000), and is shown once.
- **`POST /oauth2/register`**, when `CLAVIA_CLIENT_REGISTRATION=token`, for a bearer of an
  initial access token: software registers itself. A client registered this way is **always
  third-party**, so it never reaches a system API and is asked for consent. It may hold the code
  flow and refresh tokens, keeps PKCE, and uses https redirect URIs, or loopback ones for a native
  application. Discovery names `registration_endpoint` only when registration is on.
- **`GET`, `PUT` and `DELETE /oauth2/register/{client_id}`**, with the registration access token
  the client was given: it reads, replaces or deletes its registration, and the token is replaced
  at each update. An operator's client is never reachable there.
- **`bin/clavia clients:purge-unused`**, to run daily: deletes a self-registered client never
  issued a token after `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME` days.

**Settings**

| Setting | Default | What it does |
|---|---|---|
| `CLAVIA_TOKEN_MAX_FAILURES` | 20 | Failed client authentications or grants per subject within the window before `429` |
| `CLAVIA_TOKEN_FAILURE_WINDOW` | 300 s | The window those are counted in; every failure restarts it |
| `CLAVIA_PAR_LIFETIME` | 60 s | How long a pushed request's `request_uri` is good for |
| `CLAVIA_DPOP_PROOF_LIFETIME` | 60 s | How old a DPoP proof may be |
| `CLAVIA_DPOP_NONCE_LIFETIME` | 300 s | How long a DPoP nonce is current |
| `CLAVIA_BREACHED_PASSWORD_CHECK` | `false` | Refuse passwords found in Pwned Passwords |
| `CLAVIA_CLIENT_REGISTRATION` | `off` | `token` opens `/oauth2/register` to holders of an initial access token |
| `CLAVIA_CLIENT_REGISTRATION_MAX_PER_ADDRESS` | 20 | Registrations one client address may ask for per window |
| `CLAVIA_CLIENT_REGISTRATION_WINDOW` | 3600 s | The window those are counted in |
| `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME` | 30 days | How long a self-registered client never used is kept |

**Migrations**: `0026` to `0035`, applied by `bin/clavia db:migrate`. All of them add tables,
columns or indexes; none rewrites existing data.

**Management API scopes**: `read:signing_keys`, `create:signing_keys`,
`read:initial_access_tokens`, `create:initial_access_tokens` and `delete:initial_access_tokens`.
On an existing server, run `bin/clavia management-api:register` once after upgrading: it adds them
to the Management API, keeping its name. Then give them to the roles (and the machine clients'
grants, with `clients:grant`) that should hold them: nobody holds a new scope until then.

### Changed

- **Failures are limited at the token, introspection, revocation and device authorization
  endpoints.** Past `CLAVIA_TOKEN_MAX_FAILURES` within the window, the endpoint answers `429` with
  `Retry-After`, before any secret is checked. Failures count per client address, and per client
  only once it has proved itself with a secret, so nobody locks a client out by sending its id. A
  busy client that does not fail is never refused.
- **New required fields in the Management API document**: a client gains `mfa_policy`,
  `require_pushed_authorization_requests`, `dpop_bound_access_tokens` and `registration`; an API
  gains `access_token_format` and `mfa_policy`. Clients that generate types from
  `docs/openapi/management-api.yaml` regenerate them.
- Bearer refusals at userinfo and the Management API may now be `invalid_dpop_proof`, and a DPoP
  request is challenged with `WWW-Authenticate: DPoP`.

### Security

- Every token this server signs is explicitly typed and checked as such (RFC 8725 §3.11): a JWT
  access token is no longer accepted as an `id_token_hint` at sign-out.
- A DPoP-bound token presented as a bearer token is refused, so binding is not optional for
  whoever steals one. A bound code redeemed with another key is refused and spent.
- A self-registered client is third-party by construction, whatever its request says, and
  registration is never open to anybody: it is off by default, and on only for holders of an
  operator's initial access token, limited in uses and time.

## [0.2.0] - 2026-11-23

Passkeys: as a second factor, and as the way in (`docs/design/passkeys.md`, phases 1 and 2).

### Added

- **Passkeys as a second factor.** People add, rename and remove passkeys at `/auth/passkeys`, after
  a recent sign-in (`CLAVIA_PASSKEY_REAUTH_WINDOW`). An account with a passkey is asked for it after
  its password, at `/auth/mfa`; a recovery code works instead, for either kind of second factor.
  The first passkey of an account with no authenticator app and no recovery codes brings a set,
  shown once.
- **Signing in with a passkey.** The login page offers passkeys in the address field's autofill and
  behind a "Sign in with a passkey" button, wherever the application lets anybody in: no address is
  typed. A passkey whose authenticator verified the person (a biometric or a PIN) is multi-factor
  by itself (`CLAVIA_PASSKEY_SATISFIES_MFA`, on by default). Every refusal looks like a wrong
  password.
- **`amr`** carries `hwk` for a device-bound passkey and `swk` for a synced one (RFC 8176), with
  `user` when nobody was verified, then `mfa`.
- **Management API**: `GET /api/v1/users/{user_id}/passkeys` and
  `DELETE /api/v1/users/{user_id}/passkeys/{passkey_id}`; users gain `passkey_count`. No new scope.
- **Audit**: `passkey.registered`, `passkey.renamed`, `passkey.removed` and
  `passkey.counter_regressed`; failed sign-ins gain the reasons `unknown_passkey`,
  `invalid_passkey` and `passkey_counter_regressed`. Nothing records a credential id or a key.
- **Settings**: `CLAVIA_PASSKEYS_ENABLED`, `CLAVIA_WEBAUTHN_RP_ID`, `CLAVIA_WEBAUTHN_RP_NAME`,
  `CLAVIA_WEBAUTHN_CEREMONY_LIFETIME`, `CLAVIA_PASSKEY_MAX_PER_USER`, `CLAVIA_PASSKEY_REAUTH_WINDOW`
  and `CLAVIA_PASSKEY_SATISFIES_MFA`, documented in `src/Configuration/Settings.php`. Every default
  is ready to use; the relying party id is the sign-in host.
- **Migration `0025_passkeys`**: the `passkeys` table. Run `clavia db:migrate` when upgrading.

### Changed

- **The sign-in origin runs one script**, `/auth/static/passkeys.js`, on the pages that need it: the
  login page, the second-factor page and the passkey pages. Those pages allow `script-src 'self'`
  with Trusted Types and no policy (no inline script, no `eval`, no other origin); every other page
  still allows no script. Every page now sends `Permissions-Policy` confining WebAuthn to this
  origin. With `CLAVIA_PASSKEYS_ENABLED=false` no page runs script.
- **`mfa_enrolled`** on a user is true for a confirmed authenticator app *or* a passkey, and
  **`passkey_count` is a new required field** of `User`: clients that generate types from
  `docs/openapi/management-api.yaml` regenerate them.
- **Turning the authenticator app off** keeps the recovery codes while a passkey remains. An
  operator's reset (`DELETE /api/v1/users/{user_id}/mfa`) still removes them.

### Security

- Passkeys are bound to the sign-in origin, matched exactly. A ceremony is single-use, short-lived
  and bound to what it answers. A signature counter that goes back refuses the sign-in and is
  audited.
- After a passkey sign-in, a passkey is never accepted as the second factor, so one device cannot
  count twice.
- Passkeys need the sign-in pages on https: an issuer that is not (loopback in development) turns
  them off, with a warning.
- Verification uses `web-auth/webauthn-lib` 5.3, behind one adapter. Attestation is `none`: the
  make of an authenticator labels a passkey and never decides anything.

## [0.1.0] - 2026-11-22

The first release: an OAuth 2.1 / OpenID Connect authorization server with interactive sign-in,
second factors, social and OpenID Connect connections, and a Management API. The OpenID Foundation
conformance suite passes the Config OP plan and the Basic OP plan, but for one test that OAuth 2.1
forbids passing (a code flow with neither PKCE nor a `nonce`); see
[`conformance/README.md`](conformance/README.md).

### Added

**OAuth 2.1**

- Authorization code flow with PKCE (S256 only), exact redirect URI matching, single-use codes
  bound to the client, the redirect URI and the challenge, and an `iss` response parameter
  (RFC 9207).
- Refresh tokens that rotate on every use, with replay detection that revokes the whole family.
- Client credentials for machine clients, scoped by a grant on an API, and the device
  authorization grant (RFC 8628).
- Token introspection (RFC 7662) and revocation (RFC 7009).
- APIs (resource servers) with permissions, an `audience` on every request, and roles that narrow
  a person's token to what their roles grant.
- Applications owned by the operator or by a third party, with a consent screen where the policy
  asks for one.
- `prompt`, `max_age` and a decision made once at the authorization endpoint; request objects are
  refused.

**OpenID Connect**

- Discovery (`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`),
  the JWKS, ID tokens and userinfo.
- RP-Initiated Logout and Back-Channel Logout, with browser sessions that have an idle and an
  absolute lifetime and a `sid`.
- Signing backends: `postgres` (the key sealed with AES-256-GCM), AWS KMS, Google Cloud KMS, Azure
  Key Vault, or your own `RemoteSigningKey` implementation. Keys rotate with a grace period during
  which the retired key stays published.

**Sign-in**

- Password sign-in with throttling per account and per client address, and a single answer for
  every kind of failure.
- Two-factor authentication: TOTP (RFC 6238) and recovery codes.
- Social sign-in with Google and GitHub, and any OpenID Connect provider an operator registers;
  an account is `(connection, subject)`, linked by address only when it is verified.
- Passwordless sign-in by email, with a code or a link.
- Self-service accounts: sign-up, email verification and password reset, each switched on per pool.
- Connections: which ways to sign in each application may use.
- Server-rendered sign-in pages with no JavaScript, light and dark.

**Management API** (`/api/v1/*`, contract in `docs/openapi/management-api.yaml`)

- Users, applications, APIs, roles and their permissions, connections, sessions and consents, with
  RFC 9457 problem documents and a request validator driven by the contract.
- Create a user without a password and mail them the link to choose one:
  `POST /api/v1/users` takes no password, and `POST /api/v1/users/{user_id}/password-reset`
  sends an invitation, or a reset to an account that has a password. It needs the new scope
  `create:user_tickets`.
- The audit trail at `GET /api/v1/audit-events`, append-only and recorded from domain events.

**Operations**

- The `bin/clavia` console: configuration, migrations, signing keys, the Management API and its
  scopes, machine clients and their grants, roles including the first administrator, audit
  purging, and development data.
- Docker Compose for development: Caddy, PHP-FPM, PostgreSQL, Redis.
- A container image for each release, `ghcr.io/clavia-auth/clavia`: the application and its runtime
  dependencies, PHP-FPM alone, configured by `CLAVIA_*` variables. How releases are made is in
  [`docs/RELEASING.md`](docs/RELEASING.md).
- A security review of every adapter in `docs/SECURITY-REVIEW.md`.

**Settings and migrations**

- Every setting is a `CLAVIA_*` variable, documented in `.env.example`; `clavia config` prints
  them as the server sees them. `CLAVIA_ROOT_DOMAIN` is the only one with no default: every
  host and the issuer derive from it, so changing it later invalidates the tokens already issued.
  Set `CLAVIA_ENV=production` in production; the default is development.
- Migrations `0001` to `0024` create the schema. They run forward only and are checksummed, so a
  migration that has been applied is never edited.
- Run `clavia management-api:register` after installing or upgrading, so the Management API's
  scopes include `create:user_tickets`.

### Security

- Passwords and client secrets are bcrypt hashes (cost 12); codes and tokens are stored as SHA-256
  digests.
- Every URL fetched on an operator's say-so (OpenID Connect discovery, back-channel logout) is
  checked against private and non-global addresses, at registration and at send time.
- No form says whether an address has an account, and a link emailed to an address changes
  something only on a POST, never on the GET a mail scanner makes.
- The sign-in session cookie is host-only and the sign-in origin runs no JavaScript.

### Not included

- Multi-tenancy.
- Request objects (`request`, `request_uri`) and the `address` and `phone` scopes.
- A queue for mail: a sign-in email is sent while the person waits.

[Unreleased]: https://github.com/clavia-auth/clavia/compare/v0.22.0...HEAD
[0.22.0]: https://github.com/clavia-auth/clavia/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/clavia-auth/clavia/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/clavia-auth/clavia/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/clavia-auth/clavia/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/clavia-auth/clavia/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/clavia-auth/clavia/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/clavia-auth/clavia/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/clavia-auth/clavia/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/clavia-auth/clavia/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/clavia-auth/clavia/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/clavia-auth/clavia/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/clavia-auth/clavia/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/clavia-auth/clavia/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/clavia-auth/clavia/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/clavia-auth/clavia/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/clavia-auth/clavia/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/clavia-auth/clavia/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/clavia-auth/clavia/releases/tag/v0.6.1
[0.6.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.6.0
[0.5.1]: https://github.com/clavia-auth/clavia/releases/tag/v0.5.1
[0.5.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.5.0
[0.4.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.4.0
[0.3.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.3.0
[0.2.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.2.0
[0.1.0]: https://github.com/clavia-auth/clavia/releases/tag/v0.1.0
