# Design: client grants on the Management API

**Status:** built · **Date:** 2026-12-11 · **Issue:** clavia-auth/clavia#336 ·
**Specifications:** RFC 6749 (§4.4 client credentials, §3.3 scope), RFC 9068 (§2.2 `sub` of a
client's own token), RFC 9470 (step-up), RFC 9457 (problem details)

Consumer: clavia-auth/clavia-dashboard#118, an application's **APIs** tab and an API's **Machine
applications** tab.

## 1. Summary

A machine client reaches an API through its **client grant**, the whole authorization decision of
the client credentials grant (RFC 6749 §4.4). The grant is one row per client and API with the scopes
the client may ask for as itself. Today grants are written only from the shell (`clavia
clients:grant`), and the Management API can't even read them. The reason is in the contract: a scope
that could write client grants "would be the scope that grants every other scope". A token holding
it could give its own client anything.

That leaves operators without a view of who may call what. The dashboard can't show which machine
applications reach an API, and to change one an operator has to run a command and know the API's
audience. The hosted providers offer both views. In Auth0, an API has a *Machine to Machine
Applications* tab and an application has an *APIs* tab, each with a switch and a permission
checklist.

This design exposes client grants on the Management API **without giving up the reason they were
shell-only**:

- **Anyone with `read:client_grants` can read them**, machines included.
- **Only a person writes them.** `update:client_grants` on a machine's own token writes nothing, so
  no token can widen its own client's access, which was the reason for the shell-only rule.
- **System APIs stay shell-only.** The Management API and the Authorization API are never granted
  over HTTP, so a person can't build a machine that administers the deployment without having access
  to the deployment.

### Goals

- An operator sees, and with `update:client_grants` changes, what each machine application may ask
  an API for, from either side.
- No credential obtained over HTTP alone can widen the access of a client it controls.
- Every change is audited, and the next token reflects it.

### Not in scope

- **Grants on system APIs over HTTP.** They stay with `clients:grant` (§2).
- **Per-grant token lifetimes, rate limits or DPoP requirements.** A client's DPoP requirement is
  already on the client.
- **Grants for clients that don't use client credentials.** What a person may let an application do
  is consent and roles, which are a different statement (`ClientGrant`'s docblock).
- **A top-level `/client-grants` collection** with filters, as Auth0 has (§2).
- **Organisations.** Clavia has none.

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Who may write | **A person only**: a token with a subject. A machine's own token is refused with `403` whatever its scopes | This is the invariant the shell rule protected, kept by the caller's kind instead of the transport. Rejected: *plain Auth0 parity* (a machine holding `update:client_grants` grants itself the world); *the scope in no role by default* (nothing in the token stops a holder, and a role can be given it later); *reads only* (the dashboard could only print a command) |
| Which APIs | **Not system APIs.** A write on the Management API or the Authorization API is refused with `409` (`SystemApiProtected`). Reads list them | A grant on a system API is administration of this deployment. Shell access is the bar for that today, and an operator account taken over through the dashboard should not lower it. `clients:grant` keeps working for them |
| Which clients | **Client credentials clients only** (`422`, as `clients:grant` refuses today) | A grant the client could never redeem is a mistake made where it should be refused |
| Scopes | **The API's permissions only** (`422`, naming the undefined values), and still intersected at issuance (`grantableOn()`) | The domain rule `ClientGrant::grant()` already applies; the endpoint inherits it |
| Shape | **Replace, as `clients:grant` does**: `PUT` sets the grant's scopes, `DELETE` removes it. `scopes: []` keeps the binding with nothing granted | One statement of what the client should hold, idempotent, with no merge rules. Rejected: `POST` plus `PATCH` with add and remove lists, where two operators' edits interleave into something neither chose |
| Where it lives | **Nested under both resources**: `/clients/{client_id}/grants[/{resource_server_id}]` holds and writes; `/resource-servers/{resource_server_id}/grants` lists | The two views the dashboard needs, each a plain list. Writing only from the client side gives one address per grant. Rejected: Auth0's top-level `/client-grants?client_id=&audience=`, which needs a grant id the model doesn't have (the key is the pair) |
| Scopes of the API | **`read:client_grants`** and **`update:client_grants`**, new | `read:clients` and `read:resource_servers` are configuration, and a grant is access, as `read:relationships` is kept apart. `update:clients` must not imply handing out access. One write scope, not `create:` and `delete:`: setting to none and removing differ only in bookkeeping |
| Granter's own reach | **Not checked.** A person may grant scopes they don't hold themselves | Their roles describe what *they* may ask an API for, which is a different statement, and `enforce_policies` may be off on that API. `update:roles` can already give anyone, the caller included, any permission on any API, so `update:client_grants` is no stronger. Rejected: "no wider than the granter", which costs a role computation per write and closes no gap |
| Step-up | **The Management API's `mfa_policy`**, as for every person's request | `AuthenticateManagementCaller` already demands it. No per-operation floor (`passkey-policies.md` §2: an API that needs more for an operation says so with RFC 9470) |
| Tokens already issued | **Removing or narrowing a grant revokes the client's live opaque tokens for that API**; a JWT lives out its lifetime | "Off" in the dashboard should mean off now for the tokens this server can recall. Widening revokes nothing. See open question 1 |
| Audit | `client.granted` on every `PUT` (the scopes before and after), new **`client.grant_revoked`** on `DELETE` | The trail names the actor (`ManagementCaller::actor()`): the operator, through the dashboard. Webhook endpoints hear both |
| Paging | **Both lists are pages** (`page`, `per_page`), as every list | An API may have hundreds of machine clients. A client's list is short, but one shape is simpler for SDKs |

## 3. Settings

None.

## 4. Model

### Domain

- **`ClientGrant`** is unchanged. `grant()` already refuses undefined scopes.
- **`ClientGrantRepository`** gains:
  - `forClient(ClientId, PageRequest): Page<ClientGrant>` and
    `forResourceServer(ResourceServerId, PageRequest): Page<ClientGrant>`, ordered by `created_at`
    then the other key, for a stable order;
  - `remove(ClientId, ResourceServerId): bool`, which returns whether a grant was there.
- **`ClientGrant`** gains **`updatedAt`**. Storage already keeps the first grant's `createdAt` when
  a grant replaces another (the upsert writes the scopes only), so a replacement moves `updatedAt`
  alone, and no `replace()` is needed.
- **Events**: `ClientAccessGranted` gains `?ScopeSet $previous` (null for a new grant), and a new
  **`ClientAccessRevoked(ClientId, ResourceServerId, Audience, ScopeSet $previous)`**.
- **`AccessTokenRepository`** gains `revokeIssuedToClient(ClientId, Audience, now): int`, for the
  client's own tokens (no subject) on that API.

### Application

- **`GrantClientAccess`** (exists) gains a guard for HTTP callers. A new **`SetClientGrant`** wraps
  it for the Management API: it refuses a caller without a person (`PersonRequired`) and a system
  API (`SystemApiProtected`), then delegates. The shell keeps calling `GrantClientAccess` directly,
  so `clients:grant` is unchanged and can still write system APIs.
- **`RemoveClientGrant`**: the same two guards, then `remove()`, revoking the client's live opaque
  tokens on that API and dispatching `ClientAccessRevoked`. Removing a grant that isn't there is
  `404`.
- `SetClientGrant` revokes the client's live tokens on that API **when the new scopes are narrower**
  (some previous scope is no longer granted).
- **`ClientGrants`** (reads): `ofClient()` and `onResourceServer()`, `404` when the client or API is
  unknown.
- **`ManagementPermission`** gains `ReadClientGrants` and `UpdateClientGrants`, with descriptions
  "View which machine applications may call which APIs" and "Modify …".
- **`PersonRequired`** is a new refusal, mapped to `403` by `ManagementApiMiddleware`, with no
  `WWW-Authenticate` challenge since no scope would help.

### Migration

`0058_client_grant_updated_at.sql` adds `updated_at timestamptz` to `client_grants`, filled from
`created_at`, then `NOT NULL`. It adds an index on `client_grants (resource_server_id, created_at,
client_id)` for the API's list, replacing `ix_client_grants_resource_server_id`.

## 5. Flows

### 5.1 Setting a grant: `PUT /api/v1/clients/{client_id}/grants/{resource_server_id}`

Body `{ "scopes": ["read:orders", "write:orders"] }`. In order, each refusal stopping the rest:

1. Token, audience, `update:client_grants` scope, and the step-up of the Management API's
   `mfa_policy` (the middleware, as today).
2. **The caller is a person** (`ManagementCaller::$userId !== null`), else `403`: "Client grants are
   written by a person. A machine client cannot write them, its own included."
3. The client exists, else `404`; the API exists, else `404`.
4. **The API is not a system API**, else `409`: "The Management API is granted from the shell only:
   `clavia clients:grant <client_id> --audience <identifier>`." The message names the command.
5. The client may use client credentials, else `422`. The client is a path parameter, so the
   problem has no pointer, and its detail names the client.
6. Every scope is a permission of the API, else `422`, pointer `/scopes`, naming the undefined ones.
7. Save. If some previous scope is gone, revoke the client's live opaque tokens for that API. Then
   dispatch `ClientAccessGranted` with the previous scopes.
8. Answer `200` with the `ClientGrant`, whether it was created or replaced. `201` for a new grant
   would make the dashboard tell two outcomes apart for no reason (open question 2).

### 5.2 Removing a grant: `DELETE /api/v1/clients/{client_id}/grants/{resource_server_id}`

Steps 1 to 4 as above. Then: no grant, `404`. Otherwise remove it, revoke the client's live opaque
tokens on that API, dispatch `ClientAccessRevoked`, and answer `204`.

### 5.3 Reading

- `GET /api/v1/clients/{client_id}/grants` (`read:client_grants`): the client's grants, one per API,
  system APIs included. `404` for an unknown client. A client without client credentials answers an
  empty page, since it may have had a grant before its grant types changed. Its grants stay, unused.
- `GET /api/v1/resource-servers/{resource_server_id}/grants` (`read:client_grants`): the grants on
  the API.
- A machine may read. There is no person rule for reads.

### 5.4 The token endpoint

Unchanged. `ClientCredentialsGrant` reads the grant, intersects it with the API's permissions, and
refuses a third-party client on a system API before that. A grant removed over HTTP means
`access_denied` on the next request, and a narrowed one means `invalid_scope` for the scope taken
away.

## 6. Interfaces

### Management API contract

- **Paths**: `/api/v1/clients/{client_id}/grants` (`listClientGrants`),
  `/api/v1/clients/{client_id}/grants/{resource_server_id}` (`setClientGrant`, `removeClientGrant`),
  `/api/v1/resource-servers/{resource_server_id}/grants` (`listResourceServerGrants`).
- **Schemas**:
  - `ClientGrant`: `client_id`, `resource_server_id`, `audience` (the API's identifier, so a reader
    needs no second call), `scopes` (as recorded; the API may have dropped some since, see
    `grantable`), `grantable` (the scopes a token can carry now, `grantableOn()`), `is_system`
    (whether the API is a system one, so a reader knows it can't write it; named as on
    `ResourceServer`), `created_at` and `updated_at`.
  - `ClientGrantPage`.
  - `ClientGrantInput`: `{ scopes: string[] }`, unique items, no other field.
- **Scopes**: `read:client_grants` and `update:client_grants` in the list `management-api:register`
  writes.
- **Info text**: the paragraph "There is no endpoint that grants a client access to an API…" becomes:
  "Client grants are read and written here by a person, never by a machine client's own token, and
  never on a system API, which is granted from the shell (`clavia clients:grant`)."
- **Audit event types**: `client.grant_revoked` joins the enum.

### Shell

`clients:grant` is unchanged and remains the only way to write a system API's grant. Its docblock
and `GrantClientAccess`'s now say "shell or person" rather than "shell only".

### Dashboard (clavia-auth/clavia-dashboard#118)

- An application that uses client credentials gets an **APIs** tab: one row per API, with an
  *Authorized* switch and the API's permissions to tick. System API rows are read-only and show the
  command.
- An API gets a **Machine applications** tab, the same seen from the other side.
- It asks for the two new scopes (`REQUESTED_SCOPES`), so an upgraded Clavia must have run
  `management-api:register` first, as with every new scope.

### SDKs

`@clavia-auth/core/management` gains the types and methods from the contract of the release. PHP's
Management client does the same.

## 7. Security rules

1. **No credential obtained over HTTP alone widens its own client's access.** A machine's token
   writes no grant (§5.1 step 2), and a person's token comes only from a first-party client, since a
   third-party client never gets a token for a system API. *Test:* a client-credentials token holding
   `update:client_grants` gets `403` on its own client and on another one.
2. **A system API is never granted over HTTP** (§5.1 step 4). The token endpoint still refuses a
   third-party client on one, whatever is recorded. *Test:* `PUT` on the Management API and the
   Authorization API answers `409`, and nothing is written.
3. **Taking access away takes effect now** for the opaque tokens this server can recall, and at the
   next token in every case.
4. **Every write is audited** with the person and the client they acted through, and is heard by
   webhook endpoints.
5. **`update:client_grants` is no stronger than `update:roles`.** That is what makes it safe to give
   to administrators, and the permission's description says so in its docblock.
6. **A refusal discloses nothing more than a read would.** `404` for an unknown client or API comes
   after the scope check, as everywhere.

## 8. Tests

- **Unit**:
  - `SetClientGrant` and `RemoveClientGrant` refuse a machine caller, a system API, an unknown client
    or API, a client without client credentials, and undefined scopes;
  - narrowing and removing revoke the client's tokens on that API and widening revokes none;
  - events carry the previous scopes;
  - a replaced grant keeps its `createdAt` and moves its `updatedAt`.
- **Persistence**: both lists page in a stable order; `remove()` reports absence; the migration
  fills `updated_at`.
- **HTTP**:
  - the four operations against the contract, every refusal as a problem document;
  - the contract test keeps the permissions list and the operations' `security` identical;
  - `client.grant_revoked` is in the audit enum.
- **Token endpoint**:
  - after a `DELETE`, `client_credentials` answers `access_denied` and an earlier opaque token fails
    introspection;
  - after a narrowing `PUT`, the removed scope is `invalid_scope`.
- **End to end**: the dashboard's #118 scenario: grant a seeded machine client on a test API, take a
  token, narrow the grant, and see the token refused.

## 9. Slices

1. **Reading grants.** `updated_at` migration, repository lists, `ClientGrants`, `read:client_grants`,
   the two `GET` operations and `ClientGrant` / `ClientGrantPage` in the contract.
   *Done when* both lists answer against the contract, and `clients:grant` keeps `created_at` on
   replace.
2. **Writing grants.** `PersonRequired`, `SetClientGrant`, `RemoveClientGrant`,
   `update:client_grants`, `PUT` and `DELETE`, `ClientAccessRevoked` and `client.grant_revoked`,
   token revocation on narrowing and removal, and the contract's new info text.
   *Done when* every refusal in §5.1 and §5.2 has its test, and a machine token with the scope
   writes nothing.
3. **Docs and release notes.** CLAUDE.md (*Client credentials*), `docs/guides/getting-a-token.md`,
   `docs/PRODUCTION.md` (give the scopes to the administrators' role), and CHANGELOG's upgrade note:
   run `management-api:register` before upgrading the dashboard.
   *Done when* the guides describe both ways to grant, and the upgrade note names the two scopes.

Slice 1 can ship alone, and the dashboard's read-only view can follow it.

## As built

Built in #338, #339, #340 and #343.

- **Issuance and a grant write are serialised on the grant's row** (#343). `ClientCredentialsGrant`
  reads the grant with `lockForIssuance()` (`FOR SHARE`) in a transaction that lasts until its
  token is stored. A narrowing's upsert or a removal's `DELETE` takes the row's exclusive lock, so
  it waits for a token in flight, and its revocation, a later statement, sees that token. A token
  asked for during a write waits for it and reads the new grant. Tokens under one grant don't wait
  for each other: the lock is shared.

- **Undefined scopes** are refused by `SetClientGrant` before the grant is written, as
  `UndefinedScopes`, so the problem points at `/scopes`. The domain's own check stays behind it.
- **The shell revokes too.** Narrowing is detected in `GrantClientAccess`, which `clients:grant` and
  `SetClientGrant` share, so a narrowing from the shell revokes the client's tokens on that API as
  one over HTTP does.
- **Both writes are transactional**: the grant, the revocation and the audit event together.
- **`403` for a machine's token** is a problem document (`application/problem+json`) with no
  `WWW-Authenticate` challenge, since no scope would help. The operations' `403` response
  (`PersonRequired`) describes both that and `insufficient_scope`.

## Answers

Agreed by the maintainer on 2026-12-11, each as recommended:

1. **Narrowing or removing a grant revokes** the client's live opaque tokens on that API. A JWT
   lives out its lifetime, which the dashboard says for an API whose format is `jwt`.
2. **`200`** for a `PUT`, whether it creates the grant or replaces it.
3. **System APIs' grants are listed** in a client's grants, with `is_system: true`, read-only.
