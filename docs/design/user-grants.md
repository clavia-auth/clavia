# Design: granting applications access to an API on a person's behalf

**Status:** built · **Date:** 2026-12-12 · **Issue:** clavia-auth/clavia#350 ·
**Specifications:** RFC 6749 (§3.3 scope, §4.1.2.1 error response, §5.2 `invalid_grant`), RFC 8628
(§3.5 device grant errors), RFC 9126 (§2.3 pushed request errors), RFC 9207 (`iss` in the
authorization response), RFC 9068 (§2.2.3 `scope` of a JWT access token)

Follows `client-grants.md` (#336), whose grants are the machine half of this one. Consumer: a
dashboard issue, cut from §9.

## 1. Summary

A client grant says what a machine application may ask an API for **as itself**. Nothing says which
applications may ask an API for a token **on a person's behalf**. Today an application using the
authorization code grant or the device grant may name any API in `audience`, unless it is a
third-party application asking for a system API, or an unvetted one asking for an API that doesn't
accept self-registered applications. The token then carries what the person's roles hold there
(when the API enforces roles) and what the person consented to (when consent is asked).

Roles say what a **person** may do at an API. They don't say which **applications** may act for
them, nor how much of the person's reach an application gets. So an operator can't say "only the
billing back office may call the Billing API for its users", and can't stop a reporting front end
that only needs `reports:read` from carrying `reports:write` whenever its user holds it.

This design adds the missing statement, as Auth0 does with a client grant whose subject type is
`user`:

- **A user grant**: one per application and API, with the scopes the application may carry when
  it acts for a person. Stored beside client grants, with a subject type telling them apart.
- **An API's user access policy**: `all` (today's behaviour, and the default) or `granted`, where
  only applications holding a user grant on the API may act for people there, and only up to their
  grant.
- **Enforced at the two places a person's access is read**: when the request is made (before
  anyone signs in) and whenever a token is minted (code, device code, refresh).

### Goals

- An operator chooses which applications may call an API for people, and caps what each may carry.
- A deployment that does nothing sees nothing change: no token differs until an operator opts an
  API in.
- Taking access away takes effect at the next token, and now for the opaque tokens this server can
  recall.
- The operator can prepare grants before switching an API to `granted`, so switching locks out no
  one by surprise.

### Not in scope

- **Rich authorization requests** (RFC 9396) and **resource indicators** (RFC 8707). This is about
  which applications may name an audience, not how they describe a request.
- **Organisations** (#27).
- **A `deny_all` policy.** `granted` with no user grant is the same thing (§2).
- **A policy for machine access.** Machines already need a client grant to get any token (§2).
- **Per-grant consent rules, token lifetimes or DPoP requirements.**

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Storage | **One table.** `client_grants` gains `subject_type` (`client` or `user`), and the key becomes (client, API, subject type) | The two statements have the same shape (a client, an API, scopes intersected with the API's permissions at issuance), the same writers and the same audit. Rejected: a separate `user_grants` table, which would duplicate the repository, the migration of `updated_at`, the lock and the events for a difference of one column. The machine grant's meaning is kept by the code instead: every read names its subject type (§7 rule 1) |
| Policy values | **`all`** or **`granted`**, as `user_access` on the API | `all` is today. `granted` admits only applications with a user grant. Rejected: Auth0's third value `deny_all`, which equals `granted` with no grant, and would be one more state to explain |
| Policy for machines | **None** | A machine without a client grant gets no token already: machine access is always `granted`. Rejected: a symmetric `client_access` that could only ever take one value |
| A user grant on an `all` API | **Kept, and ignored** until the API is switched to `granted` | Lets an operator grant every application that needs the API first, then switch. Rejected: applying the cap of a grant that exists even under `all`, which would make *removing* a grant *widen* the application's access: an editor whose "off" means "more" is a trap |
| Default for a new API | **`all`** | As today, and as Auth0. An API registered for people's applications works without a second step. The dashboard offers `granted` when the API is created (open question 1) |
| Requested scopes beyond the grant | **`invalid_scope`** at the request, naming the scopes; **silently narrowed** at redemption and refresh | At the request, the application asks for what its operator never gave it: a configuration mistake, refused where it is made, as `ReadRequestedAccess` refuses undefined scopes and `client_credentials` refuses ungranted ones. Later, the grant changed under a token already given: narrowed like a role taken away (`UserScope`) |
| No grant on a `granted` API | **`access_denied`** at the request, before anyone signs in; **`invalid_grant`** at redemption and refresh | The same as a third-party application on a system API, and an unvetted one on an API that doesn't accept it, today |
| Consent | **Unchanged, and on top of the grant** | The grant is the operator's word on the application; consent is the person's. A grant neither asks nor skips consent: `allow_skipping_consent` and the client's party decide that as today. Since a request beyond the grant is refused, the consent screen only ever shows granted scopes |
| Self-registered applications | **Both checks apply**, and `allow_openly_registered_clients` stays | Vetting is a statement about the application as a whole (its name and logo are shown, its redirect URIs reviewed); a grant is about one API. A user grant for an unvetted client on an API that doesn't accept such clients is refused at the write (`422`): it could never be used |
| Which clients | **Clients that may use the code or device grant** (`422` otherwise) | A grant the client could never redeem is refused where it is made, as for client grants |
| Who may write | **A person**, with `update:client_grants`, as for client grants | A user grant is no stronger than a client grant, and no stronger than `update:roles`: the person's roles still bound the token. No new scope, so no `management-api:register` run is needed for this feature |
| Who sets the policy | **`update:resource_servers`**, any caller | As `allow_skipping_consent` and `allow_openly_registered_clients`, which also decide who may act for people. A machine gains nothing for itself by flipping it: its own tokens are client grants |
| System APIs | **Policy and user grants written from the shell only** (`409` over HTTP, naming the command); `all` stays their default | Who may act for an operator on the Management API is administration of the deployment, kept to shell access as client grants are. A third-party application is still refused on a system API, granted or not |
| Narrowing and removing | **Revoke the client's live opaque access tokens held for people on that API**, when the API is `granted`. Refresh tokens are kept: the next refresh narrows or refuses | "Off" means off now for what this server can recall, as for client grants. Refresh tokens are already re-read at every refresh (`UserScope`), so revoking them would only make every person sign in again for a narrowing. A JWT lives out its lifetime |
| Switching to `granted` | **Revokes the live opaque tokens held for people on that API by clients without a user grant**, in the same transaction | The switch is a removal for every ungranted client |
| Switching to `all` | **Revokes nothing** | It widens |
| `scope` in tokens | **The narrowed scope**, in the token response, introspection and a JWT's `scope` | The cap is the token's scope, computed once at minting. RFC 6749 §5.1 already has the response say `scope` when it differs from the request |
| `aud` | **Single-valued**, unchanged | One API per request, as `audience` is today |
| Concurrency | **Minting reads the user grant `FOR SHARE`** in its transaction, as `client_credentials` does (#343) | A narrowing waits for a token in flight, and its revocation sees it |

## 3. Settings

None.

## 4. Model

### Domain

- **`SubjectType`**, a new enum: `Client` (`client`) and `User` (`user`).
- **`ClientGrant`** gains `SubjectType $subject`. `grant()` takes it, and its docblock describes
  both statements. `grantableOn()` is unchanged.
- **`UserAccess`**, a new enum: `All` (`all`) and `Granted` (`granted`).
- **`ResourceServer`** gains `UserAccess $userAccess` (default `All`) and:
  - `withUserAccess(UserAccess)`, refusing a system API (`SystemApiProtected::userAccess()`) except
    from the shell's path, as `asSystem()` does for the rest;
  - `delegationCeiling(?ClientGrant $userGrant): ScopeSet|false|null`: `null` when the API admits
    every application (`all`), the grant's `grantableOn()` when it is `granted` and there is a
    grant, `false` when there is none. One rule, read by the request and by minting.
- **`ClientGrantRepository`**: every method takes a `SubjectType` (`find`, `lockForIssuance`,
  `remove`, `forClient`, `forResourceServer`), and `save()` keys on the grant's own. No method reads
  both subjects at once.
- **`AccessTokenRepository`** gains:
  - `revokeHeldForPeople(ClientId, Audience, now): int`, the client's live tokens with a subject
    on that API (`user_id IS NOT NULL`), the mirror of `revokeIssuedToClient()`;
  - `revokeHeldForPeopleExcept(Audience, list<ClientId> $granted, now): int`, for the switch to
    `granted`.
- **Events**:
  - `ClientAccessGranted` and `ClientAccessRevoked` carry the subject type;
  - `ResourceServerChanged` already lists the changed fields, which the audit records as
    `resource_server.updated`: `user_access` becomes one of them.

### Application

- **`DelegatedAccess`**, new: `ceiling(ClientId, ResourceServer, lock: bool): ScopeSet|false|null`.
  It finds the user grant (locked when minting) and asks `delegationCeiling()`. When the API is
  `all`, it reads nothing.
- **`ReadRequestedAccess`** (the authorization endpoint, `/oauth2/par` and the device authorization
  endpoint) asks `DelegatedAccess` after its vetting check. `false` is `access_denied`; a requested
  scope of the API outside the ceiling is `invalid_scope`.
- **`UserScope`** (code, device code, refresh) asks it after `mayReach()`. `false` is
  `invalid_grant`; a ceiling intersects the API's scopes before roles do.
- **`DeviceCodeGrant`** runs its minting in a transaction if it doesn't already, so the grant's
  shared lock lasts until the token is stored, as in the other two.
- **`SetClientGrant`** and **`RemoveClientGrant`** take the subject type. For `user`: the client
  must allow `authorization_code` or the device grant, and an unvetted client must be accepted by
  the API (`422` each). Revocation on narrowing and removal calls `revokeHeldForPeople()`, only when
  the API is `granted`.
- **`GrantClientAccess`** (shared with the shell) does the same, so `clients:grant` revokes too.
- **`UpdateResourceServer`** handles `user_access`: a system API is refused (`409`); switching to
  `granted` revokes in the same transaction.

### Migration

`0059_user_grants.sql`:

- `client_grants.subject_type varchar(6) NOT NULL DEFAULT 'client'`, with a check on the two
  values; the default fills every existing row with `client`, then is dropped so every write names
  one.
- The primary key becomes `(client_id, resource_server_id, subject_type)`. The list index becomes
  `(resource_server_id, subject_type, created_at, client_id)`.
- `resource_servers.user_access varchar(7) NOT NULL DEFAULT 'all'`, with a check. Every existing API,
  system ones included, is `all`.

## 5. Flows

### 5.1 A request for a person's token

At the authorization endpoint (and `/oauth2/par`, and `/oauth2/device/code`), in
`ReadRequestedAccess`, after the audience resolves and the system and vetting checks pass:

1. The API is `all`: nothing more, as today.
2. The API is `granted` and the client holds no user grant there: `access_denied`, "This API does not
   let this application act for people." The authorization endpoint sends it to the redirect URI
   with `state` and `iss`; `/oauth2/par` and the device endpoint answer it as JSON. No one is asked to
   sign in.
3. The request names scopes of the API outside the grant's `grantableOn()`: `invalid_scope`, "The
   application is not granted on the API '…': reports:write." OIDC scopes are never capped.
4. Otherwise sign-in, step-up, the roles check and consent go on as today. Consent only ever shows
   granted scopes, since anything else was refused at step 3.

A request with no `audience` (the OIDC scopes alone) is not touched by any of this.

### 5.2 Minting

In `UserScope`, for an authorization code, a device code and a refresh token alike, inside the
grant's transaction:

1. The API is gone, or no longer accepts an unvetted client: `invalid_grant`, as today.
2. The API is `granted` and the user grant is gone (read `FOR SHARE`): `invalid_grant`, "The API
   this grant was issued for no longer lets this application act for people."
3. The API's scopes are intersected with the user grant's `grantableOn()`, then with the person's
   roles when the API enforces them, then with what was authorized (the code's or the refresh
   token's ceiling).

So a narrowed grant narrows the next token silently, as a role taken away does, and the token
response states the narrower `scope`.

### 5.3 Writing a user grant: `PUT /api/v1/clients/{client_id}/user-grants/{resource_server_id}`

Body `{ "scopes": [...] }`. Steps as for a client grant (`client-grants.md` §5.1), with:

- step 5: the client may use `authorization_code` or `urn:ietf:params:oauth:grant-type:device_code`,
  else `422`; and an unvetted client must be accepted by the API, else `422`;
- step 7: on a narrowing, when the API is `granted`, revoke the client's live opaque tokens held
  for people on that API;
- the event and the audit record carry `subject_type: user`.

`DELETE` on the same address removes it, revoking the same tokens when the API is `granted`.
Writing on an `all` API is allowed: it prepares the switch.

### 5.4 Switching an API's policy

`PATCH /api/v1/resource-servers/{id}` with `user_access` (`update:resource_servers`):

- a system API: `409`, naming the shell command;
- to `granted`: saved, then every live opaque token held for people on the API by a client without
  a user grant is revoked, in one transaction; refresh tokens fail at their next use (§5.2 step 2);
- to `all`: saved, nothing revoked.

### 5.5 The shell

- `clients:grant <client_id> --audience <identifier> --for-people [--scopes …]` writes a user
  grant, system APIs included; without `--for-people` it is the client grant, as today.
- `apis:user-access <identifier> all|granted` sets the policy, system APIs included.

## 6. Interfaces

### Management API contract

- **Paths**: `/api/v1/clients/{client_id}/user-grants` (`listClientUserGrants`),
  `/api/v1/clients/{client_id}/user-grants/{resource_server_id}` (`setClientUserGrant`,
  `removeClientUserGrant`), `/api/v1/resource-servers/{resource_server_id}/user-grants`
  (`listResourceServerUserGrants`). Same scopes, same refusals and same paging as the client grant
  operations. The existing `/grants` paths are unchanged and list client grants only.
- **Schemas**: `ClientGrant` gains `subject_type` (`client` or `user`), required, so a reader of an
  audit event or a webhook can tell them apart. `ResourceServer` gains `user_access`, which
  `ResourceServerInput` and the update accept.
- **Info text**: the paragraph on client grants says that user grants follow the same rules.
- **Audit**: no new event type. `client.granted` and `client.grant_revoked` carry `subject_type`.

### Protocol

No new parameter or metadata. The refusals are existing error codes (§5.1, §5.2).

### Dashboard (an issue cut from §9)

- An API's **Settings** chooses *Applications that may act for people*: every application, or only
  the ones granted. Switching to `granted` names the applications that would lose access (those
  with no user grant) before it is confirmed.
- An API gets an **Applications** tab beside *Machine applications*: the applications that use the
  code or device grant, each with a switch and the API's permissions to tick. On an `all` API the
  tab says the grants take effect once the policy is switched.
- An application's **APIs** tab covers both: *As itself* for client credentials, *For people* for
  the code and device grants, each shown when the application uses that grant.
- System API rows are read-only and show the command, as today.

### SDKs

`@clavia-auth/core/management` gains the four methods and the two fields from the release's contract.

## 7. Security rules

1. **A user grant never lets a machine in, and a client grant never lets an application act for a
   person.** Every repository read names its subject type, and `client_credentials` reads `client`
   only. *Test:* a client with only a user grant gets `access_denied` from `client_credentials`; a
   client with only a client grant gets `access_denied` at the authorization endpoint of a `granted`
   API.
2. **Nothing changes until an operator opts in.** Migrated APIs are `all`, and on `all` no user grant
   is read. *Test:* on an `all` API, a token is the same with or without a user grant.
3. **A refused application never shows a sign-in page** (§5.1 step 2, before sign-in).
4. **A grant only takes away.** The ceiling is intersected with the API's permissions, the person's
   roles and the person's consent; nothing in a user grant can add a scope the person doesn't hold
   or didn't agree to. *Test:* a user grant with `reports:write` for a person whose roles hold only
   `reports:read` gives `reports:read`.
5. **Taking access away takes effect at the next token**, and now for opaque access tokens (§5.3,
   §5.4). *Test:* after a narrowing, the refresh answers the narrower scope and an earlier opaque
   token fails introspection; after a removal or a switch to `granted`, the refresh is
   `invalid_grant`.
6. **System APIs are opted in from the shell only**, and a third-party application never reaches one,
   granted or not.
7. **A narrowing and a token in flight are serialised** on the grant's row, as for client grants.

## 8. Tests

- **Unit**: `delegationCeiling()` for both policies, with and without a grant, and with permissions
  the API dropped; `ReadRequestedAccess` and `UserScope` refusals; `SetClientGrant` and
  `RemoveClientGrant` for `user` (client grant types, unvetted clients, system APIs, revocation only
  when `granted`); `ResourceServer::withUserAccess()` on a system API.
- **Persistence**: the migration keeps every grant as `client` and every API as `all`; the
  repository contract keeps the two subjects apart in every method; the two revocations touch only
  tokens held for people, on that API, by those clients.
- **Integration**: the lock test of #343 for a refresh against a narrowing.
- **HTTP**: the four new operations against the contract; `user_access` on the API, `409` on a system
  API; the authorization endpoint's redirect with `access_denied` and `invalid_scope`; `/oauth2/par`
  and the device endpoint's JSON refusals; the token endpoint's `invalid_grant` and narrowed `scope`.
- **End to end**: on a test API switched to `granted`, the dashboard's client is refused until
  granted, then gets the granted scopes only.

## 9. Slices

1. **The model and minting.** `SubjectType`, the migration, the repository taking a subject type,
   `UserAccess` on the API (domain and storage only), `DelegatedAccess`, and `UserScope`'s check with
   its lock.
   *Done when* a seeded `granted` API refuses a refresh without a user grant and narrows one with a
   grant, and every existing test passes unchanged.
2. **The request.** `ReadRequestedAccess`'s check for the three endpoints.
   *Done when* every refusal in §5.1 has its test, before sign-in.
3. **The Management API.** The four operations, `subject_type`, `user_access` on the API with its
   revocation, the `409`s, and the shell's `--for-people` and `apis:user-access`.
   *Done when* §5.3 and §5.4 pass against the contract, and the shell writes on a system API.
4. **Docs and release notes.** CLAUDE.md, `docs/guides/getting-a-token.md`, `scopes-and-roles.md`
   (roles bound the person, grants the application), and the CHANGELOG: nothing changes until an
   API is switched; grant first, then switch.
   *Done when* the guides show the order to follow.

Then the dashboard issue (§6), against the core built from the release.

## Open questions

1. **Should the dashboard propose `granted` for a new API?** Recommended: yes, as an option on the
   creation form with `all` preselected, so the server's default stays `all` and an operator learns
   the choice exists.
2. **Should the server's own APIs move to `granted`**, with the dashboard's client granted when it is
   created (`seed-dev`, and the production guide's step)? It would stop any other first-party
   application from acting for an operator on the Management API. Recommended: not in this
   release. Ship the shell commands, document the hardening in `PRODUCTION.md`, and decide the
   default once deployments have run it.
3. **Paths**: separate `/user-grants` collections (as proposed) or a `subject_type` on the existing
   `/grants` ones? Recommended: separate. The shipped `/grants` paths and the dashboard's machine
   tabs keep their meaning, and no write needs a key half in the path and half in the query.

## As built

Built in #352, #353, #354 and #355.

- **`withUserAccess()` refuses nothing in the domain.** The shell must set a system API's policy, so
  the refusal (`409`) is `UpdateResourceServer`'s, as `SetClientGrant`'s is for grants.
- **The grant handlers serve both kinds**: `GrantSubject` reads the kind from the operation id.
- **Revocation is decided in one place**, `GrantClientAccess::withdrawTokens()`, for both subject
  types and the shell alike: a client grant revokes the client's own tokens, a user grant those held
  for people, and only on a `granted` API.
- **The switch to `granted` revokes more than §5.4 said**: besides the tokens of applications
  without a user grant, a granted application's tokens that carry a permission its grant doesn't
  name. Tokens minted while the API was `all` were capped by no grant. Found by an automated security
  review of #354.
- **A token being minted while the switch commits can escape it.** Minting doesn't lock the API's
  row, so a token for an ungranted application read under `all` and stored after the revocation
  lives out its lifetime; its refresh is still refused. Locking the API at every minting was judged
  out of proportion for a rare switch.
- **Requests are checked before scopes are capped**: an undefined scope is still reported as such,
  and only then a scope beyond the grant.

## Answers

Agreed by the maintainer on 2026-12-12, each as recommended:

1. **The dashboard offers `granted`** when an API is created, with `all` preselected. The server's
   default stays `all`.
2. **The system APIs stay `all`** in this release. The shell commands ship, and `PRODUCTION.md`
   describes the hardening.
3. **User grants have their own `/user-grants` paths.** The `/grants` paths keep listing client
   grants only.
