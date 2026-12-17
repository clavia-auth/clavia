# Design: multi-tenancy, part 2, organisations, branding, domains, keys and the dashboard

**Status:** agreed · **Date:** 2026-12-16 (revised from 2026-12-15) · **Issue:** clavia-auth/clavia#27

This document follows [part 1](multi-tenancy.md), which builds tenants (milestone 0.17), and is
written for the milestone after it. It assumes everything part 1 sets: the host per tenant, the
`TenantScope`, `tenant_id` and row-level security on every table, the system tenant managing the
others, the edge of part 1 §6.4 (Caddy's tenants' site and `/tls/ask`) and `KeyCustody`, as built in
0.17. The revision of 2026-12-16 adds the sixth feature, which part 1 left open (its open question 1):
how a tenant's operators reach the dashboard on their own management host. It comes from the maintainer's architecture decision record of 2026-12-13 (*Multi-tenancy et
organisations*), §4 to §6, and answers its open questions.

## 1. Summary

Five features, each usable without the others:

1. **Organisations**: inside a tenant, people grouped into the companies an application serves (B2B),
   with members, roles given within an organisation, an `organization` parameter at the authorization
   endpoint, and the chosen organisation in the tokens (`org_id`, `org_name`).
2. **Branding of a tenant and of an organisation**: a logo, an accent colour, page backgrounds and a
   name, falling back level by level to Clavia's own look.
3. **Custom CSS** for a tenant: a stylesheet its operators write, held to a parser's allowlist, served
   by Clavia from the tenant's origin.
4. **Custom domains**: a tenant's sign-in pages and endpoints on a domain of its own
   (`login.acme.example`), proven by DNS.
5. **KMS keys for tenants other than the system one**: their signing, encryption and SAML keys in the
   instance's key management service, named by references the system tenant's operators set.
6. **The dashboard for every tenant**: one dashboard deployment serving each tenant's operators on their
   own management host (`management.{slug}.{root}/dashboard`), signing them in through their own tenant,
   with a client Clavia registers in every tenant and authenticates by the dashboard's key
   (`private_key_jwt`), never by a secret per tenant.

### Goals

- An organisation is optional: a tenant without one, and an application that does not ask for one,
  behave exactly as in part 1. `organization` and `org_id` appear only when used.
- A tenant's operators administer their tenant in the dashboard as the system tenant's do theirs, and
  nothing the dashboard holds for one tenant (a session, a token, a refresh token) is usable on another.
- Nothing a tenant's operators can set reaches another tenant, another origin, or the server's
  templates.

### Not in scope

- Connections per organisation (an enterprise connection reserved to one organisation) and finding
  the organisation from the address typed (home realm discovery). Their tables will gain
  `organization_id` when they come, not before (CLAUDE.md: "Columns: only what the code reads").
- Invitations to an organisation by mail; administration delegated to an organisation's own
  administrators (open questions 3 and 4).
- Templates edited by anybody but the instance's operator; SVG logos; fonts other than Clavia's own.
- A custom domain for the management host, and so the dashboard on a custom domain.
- A dashboard deployment per tenant, or a tenant's own dashboard: one deployment serves the instance.

## 2. Decisions

### Organisations

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| What an organisation is | An aggregate of a tenant: an id `org_…` (random, like `rs_…`), a **name** (a lower-case label, unique in the tenant, usable in the `organization` parameter), a display name, and metadata (a JSON object, the rules of `app_metadata`: 16 KiB, five levels, operators only) | The id is what tokens carry and never changes; the name is what a person or a link types |
| Members | Any person of the tenant, of any connection; a person may belong to several organisations | The ADR's rule: belonging to many is an organisation's matter, never a tenant's |
| Roles in an organisation | The tenant's roles, **assigned within an organisation** (a table of their own, `organization_member_roles`, referencing the membership: a key column cannot be null, and leaving the organisation takes them; built in #512). In a token for an organisation a person holds their tenant-wide roles and that organisation's; outside one, their tenant-wide roles only. `permissionsHeld(user, API, ?organization)` | One catalogue of roles, defined once; an assignment in an organisation is a narrower grant. Rejected: roles defined per organisation, which multiplies the catalogue by the number of customers |
| One organisation per authorization | A request names at most one; the code, the refresh family and every token it yields carry it. The session carries none | The ADR's open question: one per sign-in, never a list. A person signed in once can authorize two applications for two organisations without signing in again |
| Who must name one | Per client, `organization_usage`: `deny` (the default: the parameter is `invalid_request`), `allow`, `require` | An application written for organisations asks for one; an application that is not never sees `org_id` |
| Requiring one without naming it | After sign-in, a page lists the person's organisations to choose from; none at all is `access_denied` | The ADR's open question: when the organisation is only known once the person is, the person chooses it |
| Naming one the person is not in | `access_denied` after sign-in, never before | Before sign-in, Clavia does not know who asks |
| Naming one that does not exist | `invalid_request`, redirected, before sign-in | Organisation names are not secret; an application that sends a wrong one is told |
| The claims | `org_id` and `org_name` in the ID token, the JWT access token, introspection and userinfo, when an organisation was chosen; both become reserved claim names | Auth0's names, so applications moving to Clavia keep their checks. Reserved so no custom claim can forge them |
| A refresh | Keeps the organisation, and checks the membership again: a person who left it is `invalid_grant`, nothing spent | As roles taken away stop a refresh (CLAUDE.md, *Refresh tokens*) |
| Fine-grained authorization | `organization` becomes a type of Clavia's (`ReservedType`), in Clavia's shape (`member: [user]`); the identity feed writes `organization:<id>#member@user:<id>` in the store of every API whose model declares it; the evaluation's facts (`context.clavia.subject`) gain `organizations`, the person's ids | The same rule as roles: Clavia is the source of identity, the model decides what membership means |

### Branding

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| The levels | Clavia's look, then the tenant's, the application's (#25), the organisation's. Each value falls back on its own: an organisation with a logo and no colour takes the application's colour, or the tenant's, or Clavia's | The ADR's fall-back, with the application's look, which the ADR left out, placed between them: a person signing in *for* an organisation sees it; otherwise the application they asked for |
| The values | A logo; an accent colour (`AccentColor`'s rules: the button's text colour and the link colour per scheme worked out by WCAG contrast); a page background per colour scheme, refused unless Clavia's text keeps 4.5:1 on it; a display name | The ADR's design tokens, held to the contrast Clavia already holds the accent to |
| An unvetted application | Never its look, as today; the tenant's and the organisation's still apply | Operators set those, nobody set the unvetted application's |
| Storage | PostgreSQL, like client logos (`client_logos`, `bytea`, 256 KiB): logos in a `branding_logos` table by tenant and organisation; the values with the tenant and organisation rows | Rejected: the ADR's file system or S3 (`BrandingAssetStorage`). PHP-FPM shares nothing and the Helm chart runs replicas, so disk would need S3 from the first day; PostgreSQL is already backed up and already holds the logos |
| Logos | PNG, JPEG or WebP by content, 16 to 1024 px a side, 256 KiB (`ClientLogo`'s rules) | As for applications; no SVG |
| Serving | One stylesheet per level, each a few custom properties, named by a version: `/auth/branding/tenant/style.css?v=`, `/auth/branding/organizations/{org_id}/style.css?v=`, the application's as today; the page links them in order of precedence, so the cascade applies the fall-back | No stylesheet put together per request; each file cacheable for good under its version |
| Before the organisation is known | The tenant's and the application's look; the organisation's from the page that names it | The ADR's open question. An `organization` parameter makes it known at once |

Built (#515), with two departures. The tenant's values are not columns of `tenants`, which only the system
tenant's scope may write (part 1's policy), but a table of their own, `tenant_branding`, one row per tenant, the
logo beside them; an organisation's (#516) likewise in `organization_branding`, so the logo is never read with the
organisation, its name being its display name. And the tenant's files are
`/auth/branding/tenant.css` and `/auth/branding/tenant-logo`, one path segment: `/auth/branding/tenant/style.css`
would have been an application's route with the client id `tenant`.

### Custom CSS

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Who writes it | A tenant's operators (`update:branding`), never an organisation's, never dynamic registration | The ADR's rule; the open question of organisation CSS is answered no |
| How it is held | Parsed, held to an allowlist and **written out again from the parse**: never served as sent. 32 KiB. At-rules: `@media`, `@supports`, `@keyframes` only. No function but `var`, `calc`, `min`, `max`, `clamp`, `rgb`, `rgba`, `hsl`, `hsla`, `color-mix`, `linear-gradient`, `radial-gradient`; no escape (`\`) anywhere; no `!important` | A denylist (`@import`, `url()`) misses `image-set()`, `@font-face`'s `src`, and escapes such as `\75 rl(`. Nothing that loads anything can be written, so nothing reaches another origin, and the page's policy (`style-src 'self'`, `img-src 'self'`, `font-src 'self'`) stands behind it |
| What it cannot undo | Clavia serves it inside `@layer tenant`, after a `@layer clavia-protected` holding, with `!important`, what keeps Clavia's warnings and the facts a person decides on visible (the notices, an unvetted application's warning, the redirect host on consent, the device's warning) | In the cascade, an earlier layer's important declaration wins over a later layer's (CSS Cascade 5 §6.4), and the tenant's has no `!important` at all. A tenant's operators are trusted with their own tenant's pages, so this is not a wall against a determined operator, who could still cover a notice with something else; it keeps one rule from turning the warnings off |
| The contract | The custom properties and the `clavia-` classes a guide lists (`docs/guides/branding.md`) are public: a change to them is a breaking change, said in the changelog. A test keeps every name listed present in the templates or the stylesheet | The ADR: tenants' stylesheets must not break silently between versions |

Built (#517), with one addition the layers needed: a style outside any layer wins over every layered one, so
`auth.css` now puts Clavia's own rules in `@layer clavia` and declares the order
`clavia, clavia-branding, clavia-protected, tenant` (the branding stylesheets' properties in `clavia-branding`);
without it a tenant's stylesheet could style nothing. `clavia-protected` names its colours literally, since a
tenant's stylesheet can set the custom properties. The parser is sabberworm/php-css-parser, strict. A security review
found the layer too narrow a wall (a negative margin, `text-indent`, `zoom` or `-webkit-text-fill-color` still hide a
notice), so a page carrying a notice or a decision (the consent screen, a device's approval) is served without the
tenant's stylesheet at all, the layer kept beside it; and what is served is held to what was judged: control
characters and unicode ranges refused, at-rule preludes, a value's words, strings and selectors checked, the text
written out parsed again and required to write out the same.

### Custom domains

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Which host | The auth host only; the management host stays the derived one | The sign-in pages are what people see; the Management API is for programs, and its audience would otherwise change |
| Proof | A DNS `TXT` record, `_clavia-challenge.<domain>`, holding a value Clavia gave; checked when the operator asks and again every day; a domain whose record goes is switched off after seven days | Whoever controls the zone controls the name; switching off a lapsed domain stops it serving a tenant it no longer belongs to |
| Uniqueness | A domain belongs to one tenant in the instance: verified for one tenant at a time (a unique index across tenants on the domains serving, `uq_tenant_domains_serving`), though several may add it; resolved before any scope by one function that answers a serving domain's tenant alone (`clavia_tenant_served_at()`), the rows otherwise the tenant's (`tenant_domains`, row-level security) | A host must name one tenant; that a domain is taken is no secret, DNS publishes it. Uniqueness at adding would let a tenant hold a name it never proves |
| The issuer | Each host is an issuer of its own (open question 1, settled on #518): tokens name the issuer of the host they were minted on, the derived auth host keeps serving beside the domain, and both publish and sign with the tenant's keys. What crosses requests records its host (`custom_domain`: codes, refresh families, access tokens, pushed requests, device requests, sessions) and is used there alone; introspection and back-channel logout name the issuer recorded | Relying parties move one by one; one issuer per tenant would move them all at once, and a lapsed domain would move them back |
| TLS | Caddy's `ask` (part 1, §6.4) also approves verified domains | The certificate is got on demand, as a tenant's derived hosts are |
| The edge | With `CLAVIA_CUSTOM_DOMAINS` on, the tenants' catch-all site serves a host matching neither `auth.*.{root}` nor `management.*.{root}` with the auth host's rules (`import auth_host`) instead of `404`; off, it stays `404`. Chosen by the setting through Caddy's environment (`import other_hosts_{$CLAVIA_CUSTOM_DOMAINS:false}`) | Part 1's site refuses every other host, so a verified domain would get its certificate and a `404`. A host reaching PHP is still resolved by `ResolveTenant`, which knows only verified domains: at the edge the setting opens the door, in PHP the domain's row does |
| A passkey | Belongs to the host it was made on | Its RP ID is a host (WebAuthn L3 §5.1.3): passkeys made on the derived host are not offered on the custom domain, and the guide says so |

### Keys for tenants other than the system one

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Where references live | In an instance table, `tenant_key_references` (tenant, usage, state, reference), written only from the system tenant's scope; the system tenant keeps its settings | References are settings of the instance's provider account, which every tenant shares. A tenant's operators naming them could name another tenant's key |
| One reference, one tenant | A unique index across the instance on the reference, and on the key it names, known by its public half's RFC 7638 thumbprint (#519): a provider takes several spellings of one key (AWS a key's id or its ARN), so the system tenant's keys and the tenant's other usages are compared by thumbprint too | Two tenants signing with one key would be one provider |
| What is checked | The provider's form, as at boot (`EncryptionKeyReferences`, `SamlKeyReferences`; an alias refused); then the public key read once and its algorithm and size checked, and for a signing key one signature verified, before the reference is saved | A reference is accepted only once it is known to work |
| Moving back, and the database's keys (settled on #519) | A usage at the provider stays there: its references are rotated, never removed. The tenant's own keys of that usage are no longer used nor published, with no grace: Clavia is not 1.0, and the maintainer took the break | Going back would need the provider's keys published until their tokens expire, a step of its own |
| The backend per tenant | `postgres` (part 1's default) or the instance's remote backend, when `CLAVIA_SIGNING_BACKEND` names one; the credentials stay the instance's. `KeyCustody` (part 1, #495) answers per tenant and usage from these rows: a tenant with references keeps no key of that usage in the database, and its key operations answer `409` as the system tenant's do | One provider account per instance; separate accounts per tenant would be per-tenant credentials, a later step |
| Rotation | As for the system tenant with a remote backend: the operator moves references (next, active, retired); the retired key stays published for its grace | The rotation rules of `docs/design/signing-key-rotation.md`, with the references in a table instead of the environment |

### The dashboard of every tenant

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| One deployment | The dashboard serves every tenant, told apart by the host it is served on: `management.{root}` is the system tenant, `management.{slug}.{root}` the tenant `slug`. It derives the tenant's issuer by Clavia's own rule (`auth.` for `management.`), and accepts it only when that issuer's discovery names it exactly | Caddy already forwards `/dashboard` on every tenant's management host, `Host` kept. Rejected: a deployment per tenant (a configuration and a release to run per customer) |
| A client in each tenant | Clavia registers a client `clavia-dashboard` in every tenant: first-party, confidential, `authorization_code` and `refresh_token`, its redirect, post-logout and back-channel logout URIs on that tenant's management host. `TenantSetUp` makes it with the tenant; `dashboard:register` makes or updates it in every tenant (an upgrade, a changed key URL) | Part 1 §7 rule 6: a client of one tenant reaches nothing of another. Rejected: the system tenant's client accepted by every tenant, a client across tenants, which every isolation rule would have to except |
| How it authenticates | `private_key_jwt` (OIDC Core §9, RFC 7523 §2.2): every tenant's `clavia-dashboard` names the dashboard's keys by URL (`jwks_uri`, `CLAVIA_DASHBOARD_JWKS_URI`), and the dashboard signs a short assertion with its one private key | One key, held by the dashboard alone, opens every tenant's client; Clavia holds only public keys. Rejected: a secret per tenant held by the dashboard (a vault of secrets, and a channel to hand each one over at creation); secrets derived from a master key shared with Clavia (not a standard, and Clavia, holding the master, could act as the dashboard) |
| `private_key_jwt` for every client | A client method of its own, `ClientAuthMethod::PrivateKeyJwt`, open to any client that registered keys (`jwks` or `jwks_uri`, which signed request objects brought, #383), at every endpoint that authenticates a client (token, PAR, introspection, revocation, device code). The dashboard is its first user | Clavia already keeps and fetches clients' public keys and verifies JWTs against them; a machine client gains a credential that never leaves it. The conformance suite's OIDC plan has a `client_auth_type=private_key_jwt` variant to hold it to |
| The assertion | `typ` `client-authentication+jwt` or none (any other is refused, so an ID token or a request object is never taken for one); `alg` one the key suits (ES256, Ed25519, EdDSA, RS256; never `none`, a MAC or PS256); `iss` and `sub` the client id; `aud` **one string**: the issuer, or the token endpoint's URL, and at PAR its own URL too, never a list (decided on #509, 2026-12-16: `draft-ietf-oauth-rfc7523bis` asks for the issuer alone, against an assertion made for one server replayed at another's, but OIDC Core §9 recommends the token endpoint, RFC 9126 §2 requires a PAR endpoint to accept those three, and the OpenID conformance suite and most libraries send the token endpoint's: the list stays refused); `exp` at most five minutes after `iat`, `iat` not ahead; `jti` spent once per client until `exp` (Redis, like DPoP's). Read by one door, `ReadClientAssertion`, as `ReadRequestObject` reads request objects | RFC 7523 §3 and its revision. Every check is one the request object's door already makes, held to the token endpoint's rules (one method per request, `invalid_client`) |
| Who may use a tenant's dashboard | That tenant's people holding its Management API's roles, as in the system tenant: the administrator a tenant is created with holds `Administrator`. The tenants' scopes stay the system tenant's, so the Tenants page shows only there | Nothing new to decide: the dashboard asks the tenant's own Management API, which already decides |
| Sessions | Each session is the host's: `__Host-` cookies are host-only, and the dashboard records the issuer a session was made with and refuses it on any other host. A back-channel logout token is accepted only from the issuer of the host it is posted to | A session handle carried by hand to another tenant's host must mean nothing there (part 1 §7 rule 6, for the dashboard) |
| The system tenant's client | Also `private_key_jwt`, registered by `dashboard:register` like every other; the dashboard still accepts a client secret for the system tenant alone, for one minor version, so an upgrade can move in two steps | One mechanism in the dashboard, and no secret left in its configuration after the move (open question 5) |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_CUSTOM_DOMAINS` | `false` | Whether tenants may add custom domains: the edge must be ready for names outside `{root}` |
| `CLAVIA_CUSTOM_DOMAIN_TARGET` | unset | The name a custom domain's `CNAME` points at, shown to operators; required when `CLAVIA_CUSTOM_DOMAINS` is on |
| `CLAVIA_DASHBOARD_JWKS_URI` | unset | Where the dashboard publishes its public keys (`https://management.{root}/dashboard/.well-known/jwks.json` in the kits); unset, no tenant gets a dashboard client and `dashboard:register` refuses. Held to `OutboundUrlPolicy` like any `jwks_uri` |
| `CLAVIA_CLIENT_ASSERTION_LIFETIME` | `300` | The longest an assertion may live, `exp` minus `iat`, seconds (30–600) |

The dashboard gains `DASHBOARD_CLIENT_KEY` (its private key, a JWK) and publishes the public half; its
`CLAVIA_CLIENT_SECRET` becomes optional (§2, *The system tenant's client*).

## 4. Model

- **`Domain\Organization`**: `Organization`, `OrganizationId`, `OrganizationName`, `OrganizationMetadata`,
  `Membership`, `OrganizationRepository` (members included), `OrganizationUsage` (on `Client`).
  Events: `OrganizationCreated`, `OrganizationChanged`, `OrganizationDeleted`, `MemberAdded`,
  `MemberRemoved`; `RoleGiven` and `RoleTaken` gain the organisation.
- **`Domain\Rbac`**: roles given within an organisation (`assignIn`, `unassignIn`, `rolesIn`);
  `rolesOf()` and `permissionsHeld()` take an optional organisation.
- **`Domain\OAuth2`**: `AuthorizationCode`, `RefreshToken` and `AccessToken` gain an optional
  `OrganizationId`; `AccessTokenClaims` and `IdTokenClaims` add `org_id` and `org_name`.
- **`Domain\Claims`**: `org_id`, `org_name` reserved; a source `organization` (id, name, metadata by
  pointer) for custom claims.
- **`Domain\Authorization`**: `ReservedType::Organization`; `FeedSubject` gains `organization:`.
- **`Domain\Branding`**: `Branding` (logo, accent colour, backgrounds, name, each optional),
  `PageBackground` (the contrast rule), `BrandingLevel` and `EffectiveBranding::of(levels)`, the fall-back;
  `CustomCss` (the parse's output, never the text sent) with `CustomCssPolicy`, the allowlist. The
  port `Application\Port\StylesheetParser` parses into the policy's terms; its adapter wraps a CSS
  parser (in the Vendor layer, behind the port).
- **`Domain\Tenancy`**: `CustomDomain` (the host, the challenge, verified since, lapsed since);
  `TenantKeyReference`.
- **`Domain\Client`**: `ClientAuthMethod::PrivateKeyJwt` (refused without registered keys, like
  `require_signed_request_object`); `ClientAssertionClaims` (the claims' rules, §2). Port
  `Application\Port\ClientAssertionVerifier` (its adapter on `web-token/jwt-library`, beside
  `JoseRequestObjectVerifier`, verifying with `ClientKeySets`) and `ClientAssertionReplayCache` (Redis,
  instance-wide by client and `jti`, like `DpopReplayCache`); `ReadClientAssertion`, the one door.
- **`Application\Tenancy`**: `RegisterDashboardClient` (in a tenant's scope; `TenantSetUp` calls it,
  `dashboard:register` calls it in every tenant through `EveryTenant`), and `DashboardClientDeclined` when
  `CLAVIA_DASHBOARD_JWKS_URI` is unset.
- **Migrations**: organisations, memberships and their policies; `organization_member_roles`, the roles
  given within one (#512); the organisation on codes, refresh tokens and access tokens; `branding_logos`; the
  branding columns; `tenant_domains` and `tenant_key_references` (instance tables).

## 5. Flows

### 5.1 An authorization for an organisation

1. `organization` (`org_…` or a name) is read with the other parameters, at the authorization
   endpoint, PAR and the device code endpoint (`AuthorizationRequestRules`, `ReadRequestedAccess`).
   With `organization_usage: deny` it is `invalid_request`; an unknown one is `invalid_request`; both
   redirected with `state` and `iss`.
2. The sign-in proceeds as today, wearing the organisation's look when it was named.
3. After the first factor and any step-up, before roles: with no organisation named and `require`,
   the browser goes to `/auth/organization?state=…`, which lists the person's organisations (none:
   `access_denied`). A person not a member of the one named is `access_denied`.
4. Roles (step 6 of the flow in CLAUDE.md) are counted with the organisation's; consent records the
   organisation with the scopes.
5. The code carries the organisation; redemption puts `org_id` and `org_name` in the tokens; the
   refresh family keeps it.
6. A refresh checks the membership again (`invalid_grant`, nothing spent, if it is gone).

### 5.2 Branding

The page asks `EffectiveBranding` for the tenant, the application (when vetted) and the organisation
(when known), links the stylesheets of the levels that hold any value, in order, and takes the logo and
the name from the first level that has one. Custom CSS is linked last, inside its layer.

### 5.3 Saving custom CSS (`PUT /api/v1/branding/css`, `update:branding`)

1. Over 32 KiB is `422`.
2. Parsed through `StylesheetParser`; anything outside `CustomCssPolicy` is `422`, each refusal with
   its line and what was refused, never the text around it.
3. Saved as written out from the parse, with a new version; `BrandingChanged` lists `css`.

### 5.4 A custom domain

1. `POST /api/v1/custom-domains` (`create:custom_domains`) with the host: refused when
   `CLAVIA_CUSTOM_DOMAINS` is off (`409`), when the host is under `{root}` or is an IP address (`422`),
   when another tenant holds it (`409`). The answer gives the `TXT` record to publish and the `CNAME`
   target.
2. `POST …/{id}/verify` reads the record through `DnsTxtRecords` (a port); found, the domain is
   verified, and from then on resolves to the tenant and passes Caddy's `ask`. Not found, nothing changes
   (`409`); verified by another tenant meanwhile, `409`.
3. `domains:check` (daily) reads every verified domain's record again; one missing for seven days is
   switched off, `CustomDomainLapsed` recorded in the tenant's trail. A lapsed domain serves again once
   verified again.

### 5.5 A tenant's KMS keys (`PUT /api/v1/tenants/{tenant_id}/keys`, `update:tenants`, system tenant)

The body names the references by usage (`signing`, `encryption`, `saml_signing`, `saml_encryption`) and state
(`active`, `next`, `retired`); a usage left out is unchanged. Refused in order: the system tenant (`409`, its keys are
the settings'); a usage whose backend is `postgres` (`409`); a reference the settings name (`409`); references the
domain refuses (`422`, a SAML pair that is not one included); each new one checked at the provider (§2, `422` at its
member). Then saved in one transaction, a reference another tenant holds refused by the index (`409`).
`tenant.updated` lists the usages changed, never a reference. As built on #519, the tenant's `postgres` keys of a
usage moved to the provider are no longer used, with no grace (§2).

### 5.6 Authenticating a client by its key (`private_key_jwt`)

At the token endpoint (and PAR, introspection, revocation, device code), after the request's own checks:

1. `client_assertion_type` and `client_assertion` together, and nothing else of a client's credentials
   (no `Authorization` header, no `client_secret`): anything mixed is `invalid_client`, as today.
2. The client the assertion's `iss` names (and `client_id`, when sent, the same) must be registered with
   `private_key_jwt`: the method is the client's, never the request's choice.
3. `ReadClientAssertion`: the header (`typ`, `alg`, `kid`), the signature with the client's keys
   (`ClientKeySets`: a `jwks_uri` read again for an unknown `kid`, at most once a minute), then the claims
   (§2), then the `jti` spent. Every refusal is the same `invalid_client` (401 with `WWW-Authenticate`), the
   reason logged, and counts in `ClientFailureThrottle` as a wrong secret does; once verified, the client has
   proved itself, so failures count against it too.

### 5.7 A tenant's operator in the dashboard

1. The operator opens `https://management.unyc.{root}/dashboard`. The dashboard reads the host, derives
   the issuer `https://auth.unyc.{root}`, and reads its discovery (cached), which must name that issuer.
   A host outside `{root}`'s two patterns, or an issuer whose discovery does not answer, is the dashboard's
   own `404`.
2. Sign-in as today (pushed request, PKCE, the tenant's Management API as audience), with the client
   `clavia-dashboard` of that tenant, authenticated by its key at that tenant's token endpoint. The operator
   signs in on `auth.unyc.{root}`, with that tenant's account and factors.
3. The session is recorded with its issuer; a request on another host with that handle is refused and the
   session left alone.
4. Every page calls `https://management.unyc.{root}/api/v1/` with the session's token; Clavia decides as
   for any caller of that tenant's Management API.
5. Sign-out through that tenant's end-session endpoint; a back-channel logout from that tenant ends its
   sessions only.

## 6. Interfaces

- **Management API**: `/api/v1/organizations` (list with `q` and `ids`, create, read, update, delete),
  `…/{org_id}/members` (list, add, remove), `…/{org_id}/members/{user_id}/roles` (list, assign,
  unassign); `GET /api/v1/users/{user_id}/organizations`; `organization_usage` on clients;
  `/api/v1/branding` (the tenant's values), `PUT|DELETE /api/v1/branding/logo`, `PUT|DELETE
  /api/v1/branding/css`; `…/organizations/{org_id}/branding` and its logo; `/api/v1/custom-domains`;
  on the system tenant, `/api/v1/tenants/{tenant_id}/keys`. New scopes: `read|create|update|delete:organizations`,
  `read|update:branding`, `read|create|delete:custom_domains`.
- **The authorization server's document**: `organization` on authorize, PAR and device code; the new
  refusals; `org_id` and `org_name` in introspection and userinfo. Discovery lists both claims in
  `claims_supported`.
- **Pages**: the organisation picker (`/auth/organization`), its catalogue entries, an
  `AuthPagesEscapingTest` case with a hostile organisation name.
- **Guides**: organisations (for an application's developer), branding and its CSS contract, custom
  domains (for an operator).
- **The dashboard**: organisations, members and their roles; the tenant's branding with a preview;
  custom CSS with the refusals pointed at their line; custom domains with the record to publish.
- **The SDKs**: an `organization` option on sign-in; `org_id` read from the tokens. `@clavia-auth/core`:
  `private_key_jwt` client authentication, and a client configured per issuer, chosen per request (the
  dashboard's need, and any multi-tenant application's).
- **Client authentication**: `client_assertion_type` and `client_assertion` on every endpoint that
  authenticates a client, in `docs/openapi/authorization-server.yaml`; discovery's
  `token_endpoint_auth_methods_supported` (and introspection's, revocation's) gain `private_key_jwt`, with
  `token_endpoint_auth_signing_alg_values_supported`; the Management API's and dynamic registration's
  `token_endpoint_auth_method` take it (registration's under the protected policy only, with keys).
- **The console**: `dashboard:register` (every tenant, or `--tenant`), idempotent; `seed-dev` runs it.
- **The dashboard**: served for every tenant by host; its keys at `/dashboard/.well-known/jwks.json`; the
  Tenants page on the system tenant alone, as today.
- **Deployment kits**: `CLAVIA_DASHBOARD_JWKS_URI` and the dashboard's `DASHBOARD_CLIENT_KEY` in the
  Compose kit and the chart; `docs/PRODUCTION.md` on registering the dashboard and moving the system
  tenant's client off its secret.

## 7. Security rules

1. An organisation's look, a tenant's look and a tenant's CSS reach only that tenant's pages, and load
   nothing from anywhere else: no URL can be written in the CSS, and the page's policy refuses one anyway.
2. Custom CSS is served as Clavia wrote it out from the parse, never as sent.
3. A token names an organisation only if the person was a member when it was issued, and a refresh
   checks again.
4. `org_id` and `org_name` cannot be produced by a custom claim.
5. A custom domain serves a tenant only once its `TXT` record proved it, and stops when the record
   lapses.
6. A key reference is set only by the system tenant's operators, after it has been checked to work,
   and names one tenant's key only.
7. A tenant's dashboard client is that tenant's: it is registered in its scope, its URIs are on its
   management host, and its tokens reach that tenant's Management API alone. No client is shared across
   tenants.
8. The dashboard's private key never reaches Clavia, and no tenant's client secret reaches the dashboard.
9. A client assertion counts only once, only at the issuer it names, only for the client that signed it,
   and only with a key that client registered; it is never taken for another kind of JWT.
10. A dashboard session is usable on the host that made it alone, and a logout token ends sessions of its
    own issuer alone.

## 8. Tests

- Domain: `OrganizationName`, `OrganizationUsage`, `EffectiveBranding`'s fall-back, `PageBackground`'s
  contrast, `CustomCssPolicy` against a corpus of attacks (`url()` and its escapes, `image-set()`,
  `@import`, `@font-face`, `@namespace`, `expression()`, comments splitting a token, unbalanced blocks).
- Acceptance: authorize with an organisation by id and by name; `deny`, `allow`, `require`; the picker;
  not a member; the claims in each token and in introspection; a refresh after leaving; roles in and out
  of an organisation; the stylesheets each page links; a saved stylesheet's output; a domain verified,
  served, lapsed.
- Integration: the identity feed's memberships against OpenFGA; the CSS parser's adapter; the DNS
  port's adapter; a tenant's KMS references against the providers' doubles, as the remote signers are
  tested today.
- Isolation (part 1's contract) for every new table.
- Client assertions: unit tests of `ClientAssertionClaims` (each claim, the lifetime, an endpoint as `aud`,
  a foreign `typ`); a contract for the verifier (genuine assertions signed with ES256, Ed25519 and RS256 keys;
  `none`, HS256, a key of another client, a tampered signature); acceptance at every endpoint, a replayed
  `jti`, a method mixed with a secret, the throttle; the conformance suite's OIDC plan with
  `client_auth_type=private_key_jwt`, its outcomes recorded as a baseline of their own.
- The dashboard client: acceptance that `TenantSetUp` and `dashboard:register` make one per tenant with
  that tenant's URIs, refuse without the setting, and that one tenant's client gets no token at another's
  token endpoint; end to end (the dashboard's Playwright suite), an operator of `acme` signing in on
  `management.acme.clavia.test/dashboard` and seeing `acme`'s accounts alone, and a session handle of
  `acme` refused on the system tenant's host.

## 9. Slices

1. **Organisations and members**: the model, migration, Management API, events and trail. *Done when*
   the operations pass against the document and the isolation contract holds.
2. **Roles in an organisation**: assignments, `permissionsHeld()` with an organisation. *Done when* a
   person's roles differ in and out of an organisation (acceptance).
3. **Authorizing for an organisation**: the parameter, `organization_usage`, the picker, the claims,
   refresh. *Done when* §5.1 passes step by step, and a client with `deny` is unchanged.
4. **Organisations in fine-grained authorization**: the reserved type, the feed, the facts. *Done when*
   a model reading membership decides with it (integration with OpenFGA).
5. **A tenant's branding**: values, logo, stylesheets, pages. *Done when* each page wears it and the
   application's look still wins where set.
6. **An organisation's branding.** *Done when* the fall-back of §2 holds value by value.
7. **Custom CSS**: the port and its adapter, the policy, the layers, the guide and its contract test.
   *Done when* the attack corpus is refused and a protected notice stays visible under a stylesheet
   that tries to hide it.
8. **Custom domains**. *Done when* the end-to-end stack serves a tenant on a second domain after a
   `TXT` record, and stops after it lapses.
9. **KMS keys for every tenant**. *Done when* a second tenant signs with a provider's key through its
   double, and a reference held by one tenant is refused to another.

10. **Client authentication by key** (clavia): `private_key_jwt` at every endpoint, the assertion's door and
    replay cache, discovery, both OpenAPI documents, registration. *Done when* §5.6 passes at each endpoint and
    the conformance suite's `private_key_jwt` plan passes its client authentication modules.
11. **A dashboard client in every tenant** (clavia): `CLAVIA_DASHBOARD_JWKS_URI`, `RegisterDashboardClient`,
    `TenantSetUp`, `dashboard:register`, `seed-dev`, the kits and `docs/PRODUCTION.md`. *Done when* every tenant
    of the end-to-end stack has one, with its own URIs, and none can be used at another tenant.
12. **The SDK** (clavia-js-core, clavia-js-next): `private_key_jwt`, and a client per issuer chosen per request.
    *Done when* the SDK signs in to two tenants of the end-to-end stack from one process.
13. **The dashboard for every tenant** (clavia-dashboard): the host to tenant rule, sessions bound to their
    issuer, the key and its JWKS endpoint, the system tenant's secret as a fallback. *Done when* an operator of
    `acme` administers `acme` on its own host, and nothing of a session crosses hosts (Playwright, against the
    end-to-end stack).

Slices 1 to 4 make a coherent release on their own; so do 5 to 7, 8 and 9, and 10 to 13. If the milestone
is too large, it splits there; **10 to 13 are recommended first**, since tenants are not administrable in the
dashboard until they land (open question 6).

## 10. Open questions

1. **The issuer of a custom domain.** *Settled on #518: an issuer per host* (§2). Either a tenant has one issuer, its primary auth host, and moving
   it to a custom domain is a deliberate migration for every relying party at once; or each host is an
   issuer of its own (Auth0's way): tokens carry the issuer of the host they were minted on, both share
   the tenant's keys, and relying parties move one by one, at the cost of recording the issuer on
   codes, refresh families and sessions (a back-channel logout token must name the issuer its relying
   party knows). *Recommendation:* an issuer per host, with one host marked primary for mail sent
   outside a request.
2. **Roles in an organisation in OpenFGA.** A tenant-wide role is the tuple `role:<id>#member@user:<id>`;
   a role held in one organisation has no faithful tuple in that shape. *Recommendation:* feed
   memberships only in this milestone, and give the evaluation's facts the organisation's roles once
   AuthZEN requests can name an organisation.
3. **Invitations.** *Recommendation:* next, reusing the password link (`SendPasswordLink`) with the
   organisation recorded, so an invited person lands as a member.
4. **Administration by an organisation's own administrators** (the ADR: they edit their design tokens).
   It needs a token scoped to one organisation on the Management API. *Recommendation:* after this
   milestone; until then the tenant's operators edit an organisation's look.
5. **Moving the system tenant's dashboard client off its secret.** `dashboard:register` switches it to
   `private_key_jwt` like every other tenant's, which breaks a dashboard still configured with only its secret.
   *Recommendation:* the dashboard release of slice 13 accepts both for the system tenant; the release notes say
   to deploy that dashboard with its key first, then run `dashboard:register`; the secret's support goes a minor
   version later.
6. **Until slice 13 ships.** Today `/dashboard` on a tenant's management host shows the system tenant's
   dashboard, whose sign-in only system tenant accounts can complete: a tenant's administrator meets a refusal
   that reads like a wrong password. *Recommendation:* now, as a fix outside this milestone, Caddy answers `404`
   for `/dashboard` on `management.*.{root}` (both Caddyfiles, `DeploymentKitTest`); slice 13 lifts it.
