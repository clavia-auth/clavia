# Design: multi-tenancy, part 2, organisations, branding, domains and keys

**Status:** proposed · **Date:** 2026-12-15 · **Issue:** clavia-auth/clavia#27

This document follows [part 1](multi-tenancy.md), which builds tenants (milestone 0.17), and is
written for the milestone after it. It assumes everything part 1 sets: the host per tenant, the
`TenantScope`, `tenant_id` and row-level security on every table, the system tenant managing the
others. It comes from the maintainer's architecture decision record of 2026-12-13 (*Multi-tenancy et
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

### Goals

- An organisation is optional: a tenant without one, and an application that does not ask for one,
  behave exactly as in part 1. `organization` and `org_id` appear only when used.
- Nothing a tenant's operators can set reaches another tenant, another origin, or the server's
  templates.

### Not in scope

- Connections per organisation (an enterprise connection reserved to one organisation) and finding
  the organisation from the address typed (home realm discovery). Their tables will gain
  `organization_id` when they come, not before (CLAUDE.md: "Columns: only what the code reads").
- Invitations to an organisation by mail; administration delegated to an organisation's own
  administrators (open questions 3 and 4).
- Templates edited by anybody but the instance's operator; SVG logos; fonts other than Clavia's own.
- A custom domain for the management host.

## 2. Decisions

### Organisations

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| What an organisation is | An aggregate of a tenant: an id `org_…` (random, like `rs_…`), a **name** (a lower-case label, unique in the tenant, usable in the `organization` parameter), a display name, and metadata (a JSON object, the rules of `app_metadata`: 16 KiB, five levels, operators only) | The id is what tokens carry and never changes; the name is what a person or a link types |
| Members | Any person of the tenant, of any connection; a person may belong to several organisations | The ADR's rule: belonging to many is an organisation's matter, never a tenant's |
| Roles in an organisation | The tenant's roles, **assigned within an organisation** (`user_roles` gains `organization_id`, part of its key). In a token for an organisation a person holds their tenant-wide roles and that organisation's; outside one, their tenant-wide roles only. `permissionsHeld(user, API, ?organization)` | One catalogue of roles, defined once; an assignment in an organisation is a narrower grant. Rejected: roles defined per organisation, which multiplies the catalogue by the number of customers |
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

### Custom CSS

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Who writes it | A tenant's operators (`update:branding`), never an organisation's, never dynamic registration | The ADR's rule; the open question of organisation CSS is answered no |
| How it is held | Parsed, held to an allowlist and **written out again from the parse**: never served as sent. 32 KiB. At-rules: `@media`, `@supports`, `@keyframes` only. No function but `var`, `calc`, `min`, `max`, `clamp`, `rgb`, `rgba`, `hsl`, `hsla`, `color-mix`, `linear-gradient`, `radial-gradient`; no escape (`\`) anywhere; no `!important` | A denylist (`@import`, `url()`) misses `image-set()`, `@font-face`'s `src`, and escapes such as `\75 rl(`. Nothing that loads anything can be written, so nothing reaches another origin, and the page's policy (`style-src 'self'`, `img-src 'self'`, `font-src 'self'`) stands behind it |
| What it cannot undo | Clavia serves it inside `@layer tenant`, after a `@layer clavia-protected` holding, with `!important`, what keeps Clavia's warnings and the facts a person decides on visible (the notices, an unvetted application's warning, the redirect host on consent, the device's warning) | In the cascade, an earlier layer's important declaration wins over a later layer's (CSS Cascade 5 §6.4), and the tenant's has no `!important` at all. A tenant's operators are trusted with their own tenant's pages, so this is not a wall against a determined operator, who could still cover a notice with something else; it keeps one rule from turning the warnings off |
| The contract | The custom properties and the `clavia-` classes a guide lists (`docs/guides/branding.md`) are public: a change to them is a breaking change, said in the changelog. A test keeps every name listed present in the templates or the stylesheet | The ADR: tenants' stylesheets must not break silently between versions |

### Custom domains

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Which host | The auth host only; the management host stays the derived one | The sign-in pages are what people see; the Management API is for programs, and its audience would otherwise change |
| Proof | A DNS `TXT` record, `_clavia-challenge.<domain>`, holding a value Clavia gave; checked when the operator asks and again every day; a domain whose record goes is switched off after seven days | Whoever controls the zone controls the name; switching off a lapsed domain stops it serving a tenant it no longer belongs to |
| Uniqueness | A domain belongs to one tenant in the instance (a table read before any scope, like `tenants`) | A host must name one tenant; that a domain is taken is no secret, DNS publishes it |
| The issuer | Open question 1 | |
| TLS | Caddy's `ask` (part 1, §6.4) also approves verified domains | Nothing more at the edge |
| A passkey | Belongs to the host it was made on | Its RP ID is a host (WebAuthn L3 §5.1.3): passkeys made on the derived host are not offered on the custom domain, and the guide says so |

### Keys for tenants other than the system one

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Where references live | In an instance table, `tenant_key_references` (tenant, usage, state, reference), written only from the system tenant's scope; the system tenant keeps its settings | References are settings of the instance's provider account, which every tenant shares. A tenant's operators naming them could name another tenant's key |
| One reference, one tenant | A unique index across the instance on the reference | Two tenants signing with one key would be one provider |
| What is checked | The provider's form, as at boot (`EncryptionKeyReferences`, `SamlKeyReferences`; an alias refused); then the public key read once and its algorithm and size checked, and for a signing key one signature verified, before the reference is saved | A reference is accepted only once it is known to work |
| The backend per tenant | `postgres` (part 1's default) or the instance's remote backend, when `CLAVIA_SIGNING_BACKEND` names one; the credentials stay the instance's | One provider account per instance; separate accounts per tenant would be per-tenant credentials, a later step |
| Rotation | As for the system tenant with a remote backend: the operator moves references (next, active, retired); the retired key stays published for its grace | The rotation rules of `docs/design/signing-key-rotation.md`, with the references in a table instead of the environment |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_CUSTOM_DOMAINS` | `false` | Whether tenants may add custom domains: the edge must be ready for names outside `{root}` |
| `CLAVIA_CUSTOM_DOMAIN_TARGET` | unset | The name a custom domain's `CNAME` points at, shown to operators; required when `CLAVIA_CUSTOM_DOMAINS` is on |

## 4. Model

- **`Domain\Organization`**: `Organization`, `OrganizationId`, `OrganizationName`, `OrganizationMetadata`,
  `Membership`, `OrganizationRepository` (members included), `OrganizationUsage` (on `Client`).
  Events: `OrganizationCreated`, `OrganizationChanged`, `OrganizationDeleted`, `MemberAdded`,
  `MemberRemoved`; `RoleGiven` and `RoleTaken` gain the organisation.
- **`Domain\Rbac`**: an assignment's optional organisation; `permissionsHeld()` takes it.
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
- **Migrations**: organisations, memberships and their policies; `user_roles.organization_id` with
  the key rebuilt; the organisation on codes, refresh tokens and access tokens; `branding_logos`; the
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
   verified, and from then on resolves to the tenant and passes Caddy's `ask`.
3. `domains:check` (daily) reads every verified domain's record again; one missing for seven days is
   switched off, `CustomDomainLapsed` recorded in the tenant's trail.

### 5.5 A tenant's KMS keys (`PUT /api/v1/tenants/{tenant_id}/keys`, `update:tenants`, system tenant)

The body names the references by usage and state. Each is checked (§2), then saved in one transaction
that retires the tenant's `postgres` keys of that usage with their grace, if the tenant changes
backend. `tenant.updated` lists the usages changed, never a reference.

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
- **The SDKs**: an `organization` option on sign-in; `org_id` read from the tokens.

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

Slices 1 to 4 make a coherent release on their own; so do 5 to 7, and 8 and 9. If the milestone is too
large, it splits there.

## 10. Open questions

1. **The issuer of a custom domain.** Either a tenant has one issuer, its primary auth host, and moving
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
