# Design: Actions, code that runs at points of the sign-in and registration flows

**Status:** proposed · **Date:** 2026-12-17 · **Issue:** clavia-auth/clavia#TBD ·
**Specifications:** RFC 6749 §4.1.2.1 (errors redirected from the authorization endpoint), OpenID Connect Core §3.1.2.6
(authentication error response), RFC 9068 (JWT access token claims), RFC 8725 §3.11 (typed tokens). The model of the
feature, not a specification, is Auth0's Actions.

## 1. Summary

An operator sometimes needs a rule no setting expresses: refuse a sign-up from a domain, copy a value from a CRM
into a token, require a second factor for one customer, notify another system after a registration. Two earlier
designs set this aside on purpose: custom claims are "declarative first, no script runs at issuance"
(`custom-claims.md` §1, §2), and webhooks cover "after the fact" but not "change the outcome"
(`webhooks.md` §1, not in scope).

This design adds **actions**: JavaScript functions, written by an operator, that Clavia runs at defined
**triggers** of its flows, in a sandbox outside the PHP process, in an order the operator sets.

- **An action returns a decision, never a side effect.** It calls `api.access.deny(…)` or
  `api.accessToken.setCustomClaim(…)`; the runtime records those calls and returns them as data. Clavia, in PHP,
  validates the decision and applies it through its own use cases. Every invariant below stays where it is
  enforced today.
- **The code never runs in PHP.** A port, `ActionRunner`, speaks to a runtime that is its own process (a container
  beside Clavia, as OpenFGA is) or a function at a cloud provider. With none configured, the feature is off.
- **Three triggers first**: `post-user-registration` (after the fact), `pre-user-registration` (may refuse) and
  `post-login` (may refuse, add claims, ask for a stronger sign-in).
- **Versioned and bound**: an action has immutable versions, one deployed; an ordered list of actions is bound to
  each trigger.

### Goals

- Managed through the Management API (then the dashboard): code, secrets, versions, bindings, a test run, a log of
  recent runs.
- A bounded cost to every flow: time, memory, size, number of actions, all limited and all failing closed where a
  decision depends on them.
- Tenants stay apart: an action is a tenant's own, runs with that tenant's data only, and shares nothing.

### Not in scope (each its own design)

- **Redirecting the person out and back** (Auth0's `api.redirect`): it needs a signed continuation, a page and a
  held request; the held-request machinery exists, the rest is a design of its own.
- **npm dependencies**: a build step with a lockfile. Until then, an action is one self-contained module, which an
  operator may bundle themselves.
- **Other triggers**: token issue for machine clients, password change, deletion, external and SCIM account
  creation, sending a message (mail or SMS), refresh.
- **Replacing declarative claims**: mappings stay the way to put a value in a token; an action is for what a mapping
  cannot say.
- **An in-browser editor**: the dashboard may add one; the contract is the Management API's.

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Where code runs | **Outside PHP, behind the port `Application\Port\ActionRunner`**, which takes an `ActionInvocation` (trigger, code, digest, event, secrets, limits) and returns an `ActionDecision` or throws `ActionRunFailed` | PHP-FPM is share-nothing and a request must not host a tenant's code. Hexagonal rule 3: the port says "run this and give me a decision", not "start a V8 isolate". Running Node from PHP (`proc_open`) would put the sandbox's escape in the process that holds the database credentials |
| What an action may do | **Return commands as data**: `deny`, custom claims, `app_metadata` changes, a step-up requirement. Clavia applies them | An action given a database or Management API client could do anything an operator can, past every rule the use cases hold (reserved claim names, scope narrowing, metadata size, one active key). Recording commands lets those rules decide, in one place, with the code Clavia already has |
| Backends | `CLAVIA_ACTIONS_BACKEND`: `none` (default), `http` (the runtime service), `aws-lambda` | The pattern of `CLAVIA_SIGNING_BACKEND`. `none` answers "unavailable" as `NoDecisionEngine` does. A Lambda gives per-run isolation and per-tenant limits to a deployment that already runs on AWS, without building a sandbox |
| The reference sandbox | A Node service (`clavia-actions-runtime`, its own repository and image) running each action in an **`isolated-vm` V8 isolate** from a pool of worker processes: a memory limit, a CPU and wall-clock timeout, no Node built-ins, no filesystem, no `process`, a fresh isolate per run | `node:vm` is documented as not a security boundary. An isolate has no access to Node's APIs unless the host passes them in, and the host passes in only `fetch`, `crypto.subtle`, `URL`, `TextEncoder`, `console` and timers. A container per run (gVisor, Firecracker) is stronger and slower: the `aws-lambda` backend is that choice made by someone else |
| Outbound calls from an action | `fetch` goes through an **egress proxy** inside the runtime that applies `OutboundUrlPolicy`'s rules: https only, never a non-global address as written or as resolved, connecting to the addresses checked, no redirect, a size bound. The runtime's network allows nothing else | An action's `fetch` is an operator-supplied URL fetched by this deployment: the SSRF case `OutboundUrlPolicy` exists for. The proxy is the runtime's own code, since Clavia's policy class is PHP; both are held to one list of cases by a shared test table (§8) |
| Secrets | Each action has **named secrets** (`[A-Z][A-Z0-9_]{0,63}`, at most 20, 2 KiB each), sealed with `SecretCipher` under `action:<id>:secret:<name>`, write-only through the API, decrypted by Clavia and **sent with each invocation**; the runtime keeps none | Like a webhook's secret and a TOTP seed they must be read back, so sealed, never hashed. A runtime that stored them would be a second place to protect, and one that could read the sealed rows would need the encryption key |
| Triggers | An enum, `ActionTrigger`: `post-user-registration`, `pre-user-registration`, `post-login`. A trigger knows its event's shape, what its decision may contain, and whether it is **blocking** or after the fact | The rules per trigger (what may be denied, which claims are allowed) belong to the domain, not to the runtime: the runtime returns whatever the code recorded, and `ActionDecision::forTrigger()` refuses the rest |
| Versions | `Action` is a name and secrets; `ActionVersion` is immutable code, identified by its **SHA-256 digest**; one is **deployed**; deploying an earlier version rolls back | The code that ran is the code a log names. The digest lets the runtime cache a compiled module and lets a log line say exactly which text produced a decision. An editable deployed action would make "what ran at 14:02" unanswerable |
| Bindings | `ActionBinding`: an ordered list of `(action, on_error)` per trigger and tenant, **at most 10** per trigger. Actions run in order; each sees the previous ones' recorded changes in its `event`; the **first `deny` stops the chain**; a later claim of the same name replaces an earlier one | A flow is the order operators want. Ten bounds the cost of one sign-in. Last-wins is what Auth0 does and what an operator composing two actions expects |
| Limits | Source at most **64 KiB**; at most **50 actions** per tenant; one run at most `CLAVIA_ACTIONS_TIMEOUT` (3 s); a blocking trigger's whole chain at most `CLAVIA_ACTIONS_FLOW_BUDGET` (10 s); isolate memory 64 MiB; a decision at most 16 KiB; console output at most 8 KiB per run | A sign-in waits for its blocking actions, so every bound is a bound on the person's wait and on a worker's. Numbers are settings (§3) so an operator with a slower CRM can widen them knowingly |
| Failure | Per binding, **`on_error`: `deny` (default for blocking triggers) or `continue`**. A timeout, an exception, an unreachable runtime, a decision the domain refuses (a reserved claim name, a size) and an unknown trigger shape are one failure | Fail closed by default, like every decision point here (`DecisionEngineFailed`). `continue` is the operator's explicit choice for an action that only enriches. One category means one answer to the person; the log keeps which |
| Time of running, blocking triggers | **Before the transaction that applies the result**, with no row locked and no transaction open; the decision is applied inside the transaction that creates the account or issues the code | Slow work runs with no lock held (`CLAUDE.md`, *Persistence*, #467). A transaction held open for a CRM call would pin a connection per sign-in |
| Time of running, post-registration | **After the fact, from an outbox**: a run row written in the transaction that records the event, sent by a worker `actions:run` | Webhooks' reasoning (`webhooks.md` §2, reliability): a rolled-back registration runs nothing; a committed one is never lost; share-nothing PHP keeps no long-lived process |
| Once per request | The outcome of `post-login` is **recorded with whatever holds the request** (login state, pending consent, pushed request) and reused when the request is resumed | The authorization endpoint decides again after each step (`CLAUDE.md`, *Authorization code with PKCE*: held, not replayed). Without this, a consent screen would run every action twice and a CRM would be called per screen |
| A step-up | An outcome asking for MFA or a passkey is **not recorded as complete**: the flow runs again after the step-up, where `event.authentication` now shows the stronger sign-in | The action must see the sign-in it is deciding on. It also means an action may run twice in one authorization and must tolerate it (stated in the guide) |
| Claims and tokens | Claims an action set are **stored on the code, the refresh family and each access token**, and read from there: never recomputed at introspection or at refresh | `ApiClaims` are worked out from the account and so can be asked again at introspection. An action is not a function of the account (it calls a CRM, it reads the clock): running it again would give another answer, and at introspection it would run on every call. Stored once, a token and its introspection agree |
| System APIs | **No action runs for a token for a system API** (the Management API, the Authorization API) | The rule custom claims follow (`ResourceServer`: "a system API takes none"). A tenant's code must not shape the token that administers the tenant |
| Who may change them | **A person only**, with `create|update|delete:actions`, never a machine token (`PersonRequired`, `403`); an action declaring the permission `set_app_metadata` also needs the caller to hold `update:users_app_metadata`, checked by the handler as a field's scope is | Code that runs on every sign-in is the strongest thing an operator can write, and a machine's own token could otherwise widen what it can do (client grants follow the same rule). `app_metadata` feeds claims and authorization, so changing it is gated as the API gates it |
| What is audited | `action.created`, `.updated`, `.deleted`, `.deployed`, `.secret_set`, `.secret_removed`, `.bound` (the trail says which fields or which trigger, never a value, never code), and **`action.denied` and `action.failed`** for a refusal or failure at a flow. A successful run is **not** an audit event: it is a metric and a log row | Configuration changes are rare and matter. A success happens at every sign-in and would be most of the trail (`token.issued` is already that); denials and failures are what an operator investigates |
| What is logged | A run row: action, version digest, trigger, status, duration, a failure category, the console output (8 KiB), the decision's *kinds* (`deny`, `claims`, `metadata`), kept `CLAVIA_ACTIONS_LOG_RETENTION_DAYS` (3) | An operator debugging an action needs its output, so it is kept briefly. Console output is the operator's own code's, and is never placed on a page or in the audit trail |
| Tenants | Every table is a tenant's (`tenant_id`, RLS, `TenantIsolationSchemaTest`); an invocation names no tenant to the runtime beyond what the event holds; the runtime caches by code digest only and keeps no state between runs | The rules of `multi-tenancy.md` apply unchanged. A shared compiled-module cache cannot leak between tenants: the same digest is the same text |
| The first adapter | `http`, the reference runtime. The decision contract (§4, §6) is the port's, so an adapter that POSTs a signed request to an operator's HTTPS endpoint and reads a decision back is possible without hosted code | Open question 1 |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_ACTIONS_BACKEND` | `none` | `none`, `http` or `aws-lambda`. Anything else is exit 78 |
| `CLAVIA_ACTIONS_URL`, `CLAVIA_ACTIONS_API_KEY` | unset | The runtime and its preshared key; both required with `http` (exit 78 otherwise). The URL is infrastructure, not held to `OutboundUrlPolicy`, called through its own bounded client with no redirect (as `CLAVIA_FGA_URL`) |
| `CLAVIA_ACTIONS_LAMBDA_FUNCTION`, `CLAVIA_ACTIONS_LAMBDA_REGION` | unset | The function and region with `aws-lambda`; `aws/aws-sdk-php` stays a Composer suggestion |
| `CLAVIA_ACTIONS_TIMEOUT` | 3 s (`#[Range]` 1–10) | One run |
| `CLAVIA_ACTIONS_FLOW_BUDGET` | 10 s (1–30) | The whole chain of a blocking trigger; never below the timeout (exit 78) |
| `CLAVIA_ACTIONS_MAX_PER_TENANT` | 50 (1–500) | Actions a tenant may hold |
| `CLAVIA_ACTIONS_LOG_RETENTION_DAYS` | 3 (1–30) | Run rows, purged by the worker |

`Settings::warnings()` says when the backend is `http` and the URL is not https outside development.

## 4. Model

### Domain: `Domain\Action`

| Type | Holds |
|---|---|
| `Action`, `ActionId` (`act_…`, never changes), `ActionName` (a lower-case label, 1 to 50 of `a-z0-9-_`, unique in the tenant) | The aggregate: name, trigger it is written for, declared permissions, the deployed version |
| `ActionTrigger` (enum) | `isBlocking()`, `allows(ActionCommand)`, the event's shape |
| `ActionVersion`, `ActionCode` (UTF-8, at most 64 KiB), `ActionDigest` (SHA-256) | Immutable code, numbered per action |
| `ActionSecretName`, `ActionPermission` (enum: `SetAppMetadata`) | |
| `ActionBinding`, `OnError` | An ordered, bounded list per trigger |
| `ActionDecision` (value object), `ActionCommand` | `deny(code, reason)`, claims for an ID token or an access token, `app_metadata` keys, `requireMfa`, `requirePasskey`, `removeScope`; `forTrigger()` refuses what the trigger does not allow |
| `ActionRun` | The log row; for post-registration also its outbox state |
| Events (`Event\`) | `ActionCreated`, `ActionChanged`, `ActionDeleted`, `ActionDeployed`, `ActionSecretSet`, `ActionSecretRemoved`, `ActionsBound`, `ActionDenied`, `ActionFailed`, each recorded by exactly one trail (`ConfigurationTrail`; the last two by `AuthenticationTrail`: `AuditTrailsTest`) |
| Repositories | `ActionRepository` (with `lockForChange()`, the secrets, the versions, the bindings), `ActionRunRepository` |

A decision's rules live on `ActionDecision::forTrigger()`:
a custom claim name is checked by `ClaimName` (no registered, standard or server-reserved name, the check issuance
repeats); `deny`'s `code` is a slug (`[a-z0-9_]{1,64}`) and its `reason` one line of at most 200 characters;
`removeScope` names a scope the request holds (a decision never adds one); `app_metadata` keys follow
`OperatorMetadata`'s rules (16 KiB, five levels) and need the action's `SetAppMetadata` permission; a pre-registration
decision may deny and set metadata and nothing else; a post-registration decision is empty (any command is a
failure to record, not an error to the person).

### Application: `Application\Action`

- **Ports**: `ActionRunner` (`run(ActionInvocation): ActionDecision`, throws `ActionRunFailed` with a category:
  `unavailable`, `timeout`, `memory`, `exception`, `compile`, `invalid_result`; never the code's own messages),
  `ActionSecrets` is `SecretCipher`'s use, not a port of its own.
- **`ExecuteActions`**: for a trigger, reads the bindings, builds each `ActionInvocation` from the event so far,
  runs in order within the flow budget, folds the decisions (§2, bindings), and returns one `FlowDecision` or the
  failure per `on_error`. The one place a chain is worked out; the three flows call it.
- **`ActionEvents`**: builds the `event` of each trigger from domain objects (§6). The one place that decides what an
  action may see.
- **Management use cases** under `Application\Management\Actions`: `CreateAction`, `ReadActions`, `UpdateAction`,
  `DeleteAction`, `DeployAction`, `SetActionSecret`, `RemoveActionSecret`, `BindActions`, `TestAction`,
  `ReadActionRuns`.
- **`RunPostRegistrationActions`**, the worker's use case (`actions:run`).

### Persistence (a migration `NNNN_actions.sql`, forward only)

`actions`, `action_versions`, `action_secrets` (sealed values), `action_bindings`, `action_runs` (the log and the
outbox, `FOR UPDATE SKIP LOCKED` as webhooks'), and a `jsonb` `action_claims` column on the authorization code, the
refresh family and the access token. Every table is tenant-isolated: `tenant_id NOT NULL`, keys and unique
constraints leading with it, foreign keys `(tenant_id, …)`, one policy `tenant_isolation`; `TenantIsolationSchemaTest`
and `TenantIsolationContract` hold them. A deployed version is a foreign key, never a copy. Deleting an action
deletes its versions, secrets, bindings and runs by cascade.

### Adapters

`Adapter\Secondary\Actions\{HttpActionRunner, LambdaActionRunner, NoActionRunner}`, factories in
`Bootstrap\Container`, the alias in `ConfigProvider`; `Fake\FakeActionRunner` in `test/Support/Fake` answers what it
is told, and `ActionRunnerContract` (§8) holds the runtime to the contract. Handlers in
`Adapter\Primary\Http\Management`, the console command `actions:run` in `Adapter\Primary\Cli`.

## 5. Flows

### 5.1 Writing, deploying, binding

1. `POST /api/v1/actions` creates a draft (name, trigger, declared permissions, code). A name taken in the tenant is
   `409`; more than `CLAVIA_ACTIONS_MAX_PER_TENANT` is `409`; code over 64 KiB or not valid UTF-8, or a trigger
   unknown, is `422` at the field.
2. `PUT …/secrets/{name}` sets a secret; the value is never read back.
3. `POST …/test` runs the **draft** against a sample event the caller sends (or a default one), through the runner,
   and returns the decision and the console output, **applying nothing**, with the real deployed secrets (the author
   may set them: `update:actions`). `409` when the backend is `none`; a runtime failure is `502` with the category.
4. `POST …/deploy` makes the draft a numbered version and deploys it; `POST …/deploy` with `{"version": n}` rolls
   back. `ActionDeployed` names the digest.
5. `PUT /api/v1/action-triggers/{trigger}/bindings` replaces the trigger's ordered list in one transaction
   (`ActionsBound`): at most 10, each action written for that trigger and deployed, none twice (`422` pointing at the
   fault).

### 5.2 `pre-user-registration` (blocking)

In `Account\SignUp`, after the pool is chosen, the screening of the password and the send limit per client address,
and **before the existence of the address is looked at**:

1. `ExecuteActions` runs the bound actions with the event (the address, the profile as submitted, never the password;
   the connection; the application).
2. A `deny` is the sign-up's answer: the page says the reason (escaped, one line); nothing is created, and an
   `action.denied` is recorded. A failure under `deny` is `503`, `action.failed` recorded, nothing created.
3. A decision's `app_metadata` joins the account's creation, in the transaction that creates it (`User::register…`).
4. Everything after is unchanged: a taken address gets what it gets today.

Running **before** the address is looked up means the action runs for a taken address too, with the same wait and the
same kind of answer, so the existence of an account is not an oracle through the action. The reason of a `deny` is the
operator's text about the request, never about an account.

### 5.3 `post-user-registration` (after the fact)

`UserSignedUp` is recorded in `AuthenticationTrail`; in the same transaction `ActionRunRepository::enqueueFor()`
writes one run per bound action (one `INSERT … SELECT`). `bin/clavia actions:run` (every minute, 50 s, a claim per
**action**, `FOR UPDATE SKIP LOCKED`, one run in flight per action as for webhooks) builds the event from the
account **as it is then** (a deleted account is `abandoned`), runs the action and records the run. A failure retries
after 5 s, 1 min and 10 min, then is `abandoned`; **at least once**, so an action must tolerate a repeat (the guide
says so; the event carries the run's stable `id`). A decision's commands are recorded and ignored.

### 5.4 `post-login` (blocking)

At the authorization endpoint, after **roles (step 6)** and before the passkey offer and consent:

1. A request already carrying an outcome (resumed) uses it. Otherwise the bound actions run with the event (the
   account, the connection, the application, the sign-in's `amr`, `acr` and `auth_time`, the API and the scope asked
   for, the account's roles holding a permission on that API, the client address and user agent). Not run: a request
   for a system API, a client-credentials grant, and `prompt=none` when an action would need a person's input
   (below).
2. `deny` is `access_denied` redirected with `state` and `iss` (OIDC Core §3.1.2.6), `error_description` the
   reason; `action.denied` recorded.
3. `requireMfa` or `requirePasskey` raises the request's floor for this request (`AuthenticationRequirement::withMinimum()`),
   exactly as the client's or the API's `MfaPolicy` does: a person who holds a factor steps up, one who can enrol
   enrols on the way, anyone else is `unmet_authentication_requirements`; `prompt=none` is
   `interaction_required`. **The outcome is not recorded**; after the step-up the actions run again on the stronger
   sign-in.
4. An outcome with no challenge is recorded with the request's holder, and the request goes on to consent.
5. At issuance the stored claims join the token: custom claims after the API's `ApiClaims`, last-wins, the 32 KiB
   limit counting both, over it a failure as a signing failure is (a `500` under its reference, nothing spent);
   `removeScope` narrows the scope after `UserScope` has; the claims are kept on the code (then the refresh family
   and each access token it mints).

A failure under `deny` is `server_error` (RFC 6749 §4.1.2.1) redirected, the reference logged. Under `continue` the
action is skipped, a counter incremented and the run row says why.

### 5.5 Every refusal at a glance

| Where | Cause | Answer |
|---|---|---|
| Management API | Not a person; a missing scope; the declared permission not held | `403` |
| Management API | Name taken, too many, a binding to an undeployed or other-trigger action | `409` / `422` |
| `test`, any backend `none` | No runner | `409`; at a flow, a failure under the binding's `on_error` |
| Pre-registration | `deny`, or a failure under `deny` | The page's reason / `503`; nothing created |
| Post-login | `deny` | `access_denied`, redirected |
| Post-login | A failure under `deny` | `server_error`, redirected, the reference logged |
| Post-login | A step-up that cannot be met | `unmet_authentication_requirements` (as MFA policies) |
| Issuance | A reserved claim name or a size overrun | The action's failure (the decision is refused whole), never a token with the claim cut |

## 6. Interfaces

### The runtime protocol (`http`)

`POST /v1/run`, `Authorization: Bearer <CLAVIA_ACTIONS_API_KEY>`, JSON:

```json
{ "request_id": "…", "trigger": "post-login", "digest": "sha256:…", "code": "…",
  "event": { … }, "secrets": { "CRM_TOKEN": "…" },
  "limits": { "timeout_ms": 3000, "memory_mb": 64, "decision_bytes": 16384, "log_bytes": 8192 } }
```

Answers `200` with `{"status": "ok", "decision": {…}, "logs": […], "duration_ms": n}` or
`{"status": "error", "category": "timeout|memory|exception|compile|invalid_result"}`. A `401` is a failure
(`unavailable`). The runtime is reached by Clavia alone (its network, a preshared key; no port published, one
pinned image, as OpenFGA under `DeploymentKitTest`).

### The action's API (what the code sees)

An action exports one function named for its trigger (`onExecutePostLogin(event, api)`,
`onExecutePreUserRegistration`, `onExecutePostUserRegistration`).

`event` is deep-frozen. Common: `tenant` (`slug`, `issuer`), `request` (`ip`, `user_agent`, `language`),
`secrets`, `action` (`id`, `version`). Per trigger:

| Trigger | Adds |
|---|---|
| `post-login` | `user` (`id`, `email`, `email_verified`, `connection`, `profile`, `app_metadata`, `roles`, `mfa_enrolled`, `passkey_count`, `created_at`), `client` (`id`, `name`, `type`, `first_party`, `unvetted`), `authentication` (`methods`, `acr`, `auth_time`), `resource_server` (`identifier`), `scopes`, `transaction` (`prompt`, `login_hint`) |
| `pre-user-registration` | `user` (`email`, `profile` as submitted; no password), `connection`, `client` |
| `post-user-registration` | `user`, `connection`, `run_id` |

Never in an event: a password or hash, a factor's seed, a recovery code, a passkey, a session, a token, another
account.

`api` records commands:

| Call | Trigger | Becomes |
|---|---|---|
| `api.access.deny(code, reason)` | pre-registration, post-login | `ActionDecision::deny` |
| `api.accessToken.setCustomClaim(name, value)`, `api.idToken.setCustomClaim(name, value)` | post-login | Custom claims, name-checked |
| `api.accessToken.removeScope(scope)` | post-login | Narrowing only |
| `api.user.setAppMetadata(key, value)` | pre-registration, post-login | Needs `SetAppMetadata`; the account's `app_metadata` through `UpdateUser`'s rules |
| `api.authentication.requireMfa()`, `.requirePasskey()` | post-login | A raised floor (§5.4) |
| `api.cache.get/set/delete(key, ttl)` | all | A small per-action, per-tenant store, `AttemptCounter`'s neighbour in Redis (keys lead with the tenant), 1 KiB a value, 100 keys, a day at most |

There is deliberately **no Management API client, no database, no scope-adding call, no way to set `sub`, `scope`,
`amr` or `acr`**.

### Management API

Contract-first (`docs/openapi/management-api.yaml`, examples, `x-displayName`, the guide
`docs/guides/actions.md`, `ManagementGuidesTest`):

| Operation | Scope |
|---|---|
| `GET\|POST /api/v1/actions`, `GET\|PATCH\|DELETE /api/v1/actions/{id}` | `read\|create\|update\|delete:actions` |
| `PUT\|DELETE /api/v1/actions/{id}/secrets/{name}` | `update:actions` |
| `GET /api/v1/actions/{id}/versions`, `POST …/deploy` | `read:actions`, `update:actions` |
| `POST /api/v1/actions/{id}/test` | `update:actions` |
| `GET /api/v1/actions/{id}/runs` | `read:actions` |
| `GET\|PUT /api/v1/action-triggers/{trigger}/bindings` | `read:actions`, `update:actions` |

The scopes join `ManagementPermission`; `ManagementContractTest` keeps document and enum equal. Everything but the
reads is `PersonRequired`. The dashboard regenerates its types and gets a screen (a separate issue in its repository).
Discovery is unchanged. A new `@clavia-auth/actions` package of types alone is published from its own repository.

### Operations

`actions:run`, every minute, in the scheduler of both kits (`DeploymentKitTest`: a scheduled command missing from a
kit fails); like every worker it serves each tenant in turn (`TenantWorker`) within one budget. Metrics
`clavia_action_runs_total{trigger, outcome}` and `clavia_action_run_seconds{trigger}`, the labels kinds only.

## 7. Security rules

- **No code in PHP, no code with a secret of Clavia's.** The runtime holds no database credential, no signing key,
  no `CLAVIA_SECRET_ENCRYPTION_KEY`, and reaches nothing but the egress proxy. An escape from the sandbox is
  contained by the network and by holding nothing.
- **An action decides nothing alone.** Everything it returns is checked by the domain: no reserved or protocol claim,
  no added scope, no change to `sub`, `amr`, `acr` or `auth_time`, no more than the trigger allows. A decision the
  domain refuses fails the action whole, never applied in part.
- **No action for a system API's token**, so no tenant's code shapes the token that administers a tenant.
- **No action runs outside its tenant's scope**, with another tenant's event, or from another tenant's row; the
  worker enters each tenant's scope as the other workers do.
- **Fail closed**, by default, at every blocking trigger, and the failure is one answer to the person.
- **A sign-up's action runs before the address is looked at**, so it is no oracle for an account's existence.
- **Secrets stay once**: sealed, write-only, sent per invocation, never logged, never in an audit detail
  (`secret` is a refused name already), never in a run row. A run's console output is the operator's and is kept
  apart from the trail.
- **The reason of a denial is the operator's own text**, escaped wherever it is printed and bounded to one line of
  200 characters; it is never built from the request.
- **Outbound from an action** is held to `OutboundUrlPolicy`'s rules by the runtime's proxy, and the two share one
  table of cases.
- **Changing an action is a person's act**, recorded, with the digest of what was deployed, never its text.
- **An action may run twice** in one authorization (a step-up) and **at least once** after a registration: stated in
  the guide, since the platform cannot make arbitrary code idempotent.

## 8. Tests

- **Unit**: `ActionDecision::forTrigger()` for every refusal (reserved names, an added scope, a command the trigger
  does not allow, size), `ActionName`, `ActionCode`, `ActionDigest`, binding rules (order, ten, no duplicate), the
  chain's folding (last-wins, first-deny, `on_error`, the budget), `ActionEvents` (what an event never contains).
- **Doubles and contracts**: `FakeActionRunner`; `ActionRunnerContract` run by the double and by `HttpActionRunner`
  against a real runtime (`CLAVIA_TEST_ACTIONS_URL`, skipped without it, as `CLAVIA_TEST_FGA_URL` is); the
  repositories' contracts and `TenantIsolationContract`.
- **Acceptance**: a pre-registration `deny` creates nothing and answers alike for a taken address; a post-login `deny`
  redirects `access_denied`; claims reach a JWT, and introspection of an opaque token reports the same stored claims
  after the action's code would answer differently; a step-up reruns the chain; a consent screen does not rerun it; a
  failure under `deny` and under `continue`; no run for a system API's token; one tenant's action never runs for
  another; a post-registration run is queued, claimed, retried and abandoned.
- **The runtime's own suite** (its repository): escape attempts (`process`, `require`, `import()`, the prototype
  chain, `Function`, constructors, timing), an infinite loop, a memory bomb, a catastrophic regex, an oversized
  decision, `fetch` to every non-global address and by DNS rebinding, a redirect; the table of `OutboundUrlPolicy`
  cases both sides run.
- **Management API**: every operation against the document (`ManagementFixtures::api()`), scopes, `PersonRequired`,
  `OpenApiExamplesTest`, `ManagementGuidesTest`, `AuditTrailsTest`.
- **End to end** (`test/e2e`): the runtime joins the stack; a Behat scenario deploys an action, signs a person in and
  reads the claim in the token.
- **Deployment**: `DeploymentKitTest` for the runtime's image, network and key, and the scheduler's `actions:run`.

## 9. Slices

1. **The model and the Management API, nothing executing.** The domain, the migration, `NoActionRunner`, the
   operations of §6 but `test` and `runs`, the events and their trail, the guide's first draft, `CLAUDE.md`.
   *Done when* an action can be created, versioned, given secrets, deployed and bound through the API, with the
   contract, tenant isolation and audit tests green.
2. **The runtime and the port.** The `clavia-actions-runtime` repository (image, isolate pool, egress proxy, its
   suite), `HttpActionRunner`, `FakeActionRunner`, `ActionRunnerContract`, the settings, the compose and Helm kits
   and the e2e stack, `POST …/test`. *Done when* a draft runs against a sample event in the e2e stack and the
   sandbox suite passes.
3. **`post-user-registration`.** The outbox, `actions:run`, the run log (`GET …/runs`), metrics, purge. *Done when* a
   registration runs its bound action once, retries a failure and abandons it, in each tenant's scope.
4. **`pre-user-registration`.** `ExecuteActions`, `SignUp`'s hook, `deny` and metadata, `on_error`, the flow
   budget. *Done when* the acceptance cases of §8 for sign-up pass, the taken-address one included.
5. **`post-login`.** The hook at the authorization endpoint, the outcome held with the request, claims stored with
   the code, the family and the tokens, `removeScope`, the step-up and its rerun, the system API exclusion. *Done
   when* claims reach JWT and introspection alike, and a consent resume does not rerun the chain.
6. **The `aws-lambda` backend.** `LambdaActionRunner`, the settings, a contract run against it where a function is
   available. *Done when* the contract passes against a deployed function.
7. **Dashboard and types.** The dashboard's screens and the `@clavia-auth/actions` package, in their repositories.

Later, each its own design: the redirect, dependencies, the token-issue trigger, and the further triggers.

## 10. Open questions

1. **Hosted code first, or an HTTP hook first?** The decision contract lets an adapter call an operator's own
   endpoint (a signed `POST`, a decision back) with none of the sandbox work, and covers most "ask my system"
   needs; hosted code covers the rest. *Recommendation:* build slices 1 to 5 on the hosted runtime as designed, but
   keep the port's contract free of anything the runtime implies, so an `endpoint` kind of action can follow as
   another adapter. If the sandbox is the risk the maintainer wants to avoid first, swap slice 2 for the HTTP hook
   and put the runtime after.
2. **Which sandbox?** `isolated-vm` (fast, in-process isolates, a single dependency with native code) against a
   container per run (gVisor or Firecracker: stronger, slower, heavier to operate) against Lambda only.
   *Recommendation:* `isolated-vm` for the reference runtime, Lambda for those who want a stronger wall, and the
   threat model of §7 written so that either holds.
3. **Retries after a registration** (5 s, 1 min, 10 min, then abandoned) against webhooks' day and a half?
   *Recommendation:* the short schedule: an action is the operator's own code, often not idempotent, and a late
   repeat is worse than a visible failure in the log.
4. **Run `post-login` for refresh?** Auth0 does. *Recommendation:* no in this design: the stored claims travel with
   the family and a refresh narrows by `UserScope` as today. A later trigger for token issue can decide it.
5. **Should an action be allowed `api.user.setAppMetadata` at `post-login` at all?** It changes the account on a
   sign-in. *Recommendation:* yes, behind the `SetAppMetadata` permission and the caller's `update:users_app_metadata`,
   recorded as the action's change in the directory trail (actor: the action).
6. **Where does a person see the logs?** The dashboard reads `GET …/runs`. *Recommendation:* no streaming in this
   design.
