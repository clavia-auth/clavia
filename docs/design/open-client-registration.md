# Design: open client registration

**Status:** agreed · **Date:** 2026-12-06 · **Issue:** clavia-auth/clavia#81 ·
**Specifications:** RFC 7591 (§3 open registration, §5 security considerations, Appendix A.1 open
versus protected registration), RFC 7592 (§2.2 update, §5), RFC 6749 §10.2 (client impersonation),
RFC 8252 (§7.3, §8.3 loopback redirects, §8.6 client impersonation), RFC 9700 §4.1 and §4.11
(redirect URIs, open redirection), MCP Authorization, revision 2026-07-28 (client registration,
security considerations), OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-00)

Builds on `docs/design/dynamic-client-registration.md` (#15), whose open question 1 this is.

## 1. Summary

Registration today (#15) is **protected** (RFC 7591 Appendix A.1.2): only the bearer of an initial
access token an operator issued may register a client. Some software meets an authorization server
it has never seen and cannot ask anybody for a token: an MCP client pointed at a new MCP server, a
desktop tool, a self-hosted application. RFC 7591 §3 says the endpoint "SHOULD allow registration
requests with no authorization" for exactly this, **open** registration (Appendix A.1.1).

Open registration makes this server a client factory for anyone on the internet. Every client it
makes carries a name nobody checked, and puts the operator's sign-in page in front of whoever
registered it. RFC 7591 §5 says it plainly: the server "MUST treat all client metadata as
self-asserted", and "a rogue client might use the name and logo of a legitimate client that it is
trying to impersonate". This design lets an operator switch it on with that cost bounded:

- `CLAVIA_CLIENT_REGISTRATION=open`: registration with no initial access token, and with one as
  today.
- A client registered openly is **unvetted**. It is third-party, as every self-registered client
  already is, so it never reaches a system API. On top of that, it never wears branding on the
  sign-in pages, its consent screen says nobody has checked it and names where the person will be
  sent, and it reaches an API only when that API accepts unvetted clients.
- A **quota per client address**, a **ceiling** on unvetted clients nobody has used yet, and
  **expiry**: an unvetted client that signs nobody in within a day is deleted, and one that stops
  being used is deleted once no refresh token it holds can still be alive.

### What MCP asks for (checked against the current specification)

The MCP authorization specification, revision **2026-07-28**, lists three ways a client gets a
client id, in this order: pre-registration, **Client ID Metadata Documents** (an https URL as the
`client_id`, pointing at the client's metadata; "authorization servers and MCP clients **SHOULD**
support" them), and **Dynamic Client Registration** (RFC 7591), which that revision **deprecates**.
It stays in the specification for at least twelve months, "for backwards compatibility with
authorization servers that do not support Client ID Metadata Documents", and authorization servers
"**MAY**" support it. Clients of earlier revisions (2025-03-26, 2025-06-18) register with RFC 7591
and nothing else.

Three more of its rules matter here:

- clients **MUST** send RFC 8707's `resource` parameter at the authorization and token endpoints,
  and MCP servers **MUST** refuse a token not issued for them. Clavia names the API with `audience`
  and ignores `resource` (`ReadRequestedAccess`). **Without `resource`, no MCP client gets a token
  an MCP server will accept, however it registered.** That is outside this design (§10, question 1);
- for client metadata documents, the authorization server "**MUST** clearly display the redirect URI
  hostname during authorization" and "**SHOULD** display additional warnings for `localhost`-only
  redirect URIs". The consent screen of §5.3 does both for every unvetted client;
- authorization servers **MUST** validate redirect URIs exactly, and **SHOULD** redirect
  automatically only to a URI they trust. Unchanged here: exact matching, and the consent screen
  before the first code.

So `open` serves the MCP clients that register with RFC 7591, and any other software that does; it
does not, alone, make Clavia an MCP authorization server. The model of "unvetted" is written so a
Client ID Metadata Document client can be one too (§4, §10 question 2).

### Goals

- An operator may open registration to anybody, and close it again.
- Nobody signing in mistakes an unvetted application for one the operator runs.
- The number of clients nobody uses stays bounded, whoever registers them and from however many
  addresses.
- Every rule of #15 holds: third-party by construction, never a system API, PKCE, exact redirect
  URIs, the operator's levers the operator's.

### Not in scope

- RFC 8707 `resource` at the authorization and token endpoints (§10, question 1).
- Client ID Metadata Documents (§10, question 2).
- **Software statements**: still refused. They are the one way an open registration could carry a
  publisher's word; without a trust list there is nothing to check them against.
- **An operator vouching for an unvetted client** (turning it into a vetted one): §10, question 3.
- **Idle expiry of clients registered with a token**: unchanged from #15 (used once, kept).
- `localhost` redirect URIs: still refused (§2, §10 question 4).

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| The switch | A third value of `CLAVIA_CLIENT_REGISTRATION`: `open`. Off by default, as before | One setting says who may register. A separate boolean would make "`off` and open" a combination to refuse |
| Tokens under `open` | **Accepted as today**: a request carrying an initial access token registers a *protected* client, spending a use. A request carrying a bad one is `401`, never downgraded to an open registration | A partner given a token keeps getting a vetted client when the operator opens registration. Falling back to open on a bad token would turn a refusal the caller must see into a silent loss of the API it was meant to reach |
| What "unvetted" is | A fact on the client's **registration**: `access` is `protected` (an initial access token) or `open`. Read where it matters through `ClientRegistrationRepository::find()` | It is how the client came to exist, which is what the registration row records. Rejected: a third `Ownership` kind read from a new id prefix. Ownership is binary everywhere (`isFirstParty()`), every check would have to learn a third value, and an id can never change if an operator later vouches for the client |
| Ownership | Third-party (`tpc_…`), as every self-registered client | §1 of #15: it is refused every system API before anyone signs in and at the token endpoint, asked for consent on every scope, given no connections. Nothing a request says changes it |
| Which APIs | An unvetted client reaches an API only when the API sets **`allow_openly_registered_clients`** (false by default; refused on a system API). Without an `audience` it may sign people in with the OpenID Connect scopes | Opening registration is the operator's choice about the whole server; exposing an API to software nobody checked is the API owner's. A default of false means switching `open` on reaches no API until one opts in. An MCP server's API is the one that opts in |
| When the API's choice is checked | At the authorization endpoint (step 4, beside the system API refusal), at code redemption, and at every refresh | Turning it off takes effect at the next token, as withdrawing roles does. A refresh refused this way is `invalid_grant` and spends nothing, like any refresh refused for a reason other than the token itself |
| Sign-in pages | **No branding** for an unvetted client: neither its name above the heading nor anything else of #25's. The pages wear this server's look | The login page is where a password is typed. A name nobody checked above "Sign in" is the phishing page this server would be hosting. Branding is already the operator's alone; the name was the one piece an open registrant could set |
| The consent screen | Says, before the scopes, that **nobody has checked this application** and that its name is what it calls itself; names the **host** the browser will be sent to after; and, when that host is a loopback address, says the application runs on this device | RFC 7591 §5 ("present warning messages to end-users about dynamically registered clients"), RFC 6749 §10.2, MCP's rules for metadata documents. The host is the one fact on the screen the registrant cannot choose freely: a code only ever goes there. A loopback redirect means any program on the device could be the one asking (RFC 8252 §8.6) |
| Consent on record | Kept, as for any third-party client, **but dropped when a self-registered client changes its `client_name` or its redirect URIs** through RFC 7592 | A person agreed to a name and a destination. A client that could rename itself, or move its redirect, after consent would turn one honest agreement into a standing one for something else. Applies to protected clients too: the same reasoning holds, and their consent screen names them the same way |
| Metadata | `RegistrationMetadata` as today, plus one refusal for an open registration: **no `backchannel_logout_uri`** (`invalid_client_metadata`) | An anonymous registrant should not be able to make this server send requests anywhere. The outbound policy bounds where, not whether; a protected client keeps it |
| `localhost` | Still refused, as today: loopback literals only (RFC 8252 §8.3) | MCP's examples register `http://localhost:…`, so some clients will be refused with `invalid_redirect_uri`. Accepting a name that can resolve elsewhere to serve them would weaken the rule for every client: §10, question 4 |
| Quota per address | **Successful open registrations** per client address per window: 10 a day by default, checked before the metadata is read, counted when a client is made. The existing count of every request (`CLAVIA_CLIENT_REGISTRATION_MAX_PER_ADDRESS`) still runs first | The issue's quota. Counting successes leaves room for a developer fixing a refused request; the per-request count already bounds the attempts |
| What an address is | An IPv4 address; an **IPv6 address's /64** | A single IPv6 host usually holds a whole /64 (RFC 7421) and can rotate through it at will: counting addresses would count nothing. Applies to both registration counts |
| A ceiling | At most `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED` unvetted clients **never used** at once. Past it, open registration answers `503` with `Retry-After`, logs a warning and counts it in the metrics; protected registration is not affected | A quota per address is defeated by many addresses. The ceiling bounds the rows anyone can make, whatever they hold. Its cost is availability of *new* open registrations while somebody floods; every client already made, and every sign-in, keeps working. Rejected: no ceiling (rows bounded only by the purge's pace), and a ceiling on all clients (an attack would then block legitimate registrations for longer, since used clients do not expire within a day) |
| Never used | An unvetted client **never issued a token** is deleted after `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME` days (1). Protected clients keep their 30 | The issue's "clients that never sign anyone in". An unvetted client can only get a token through the code flow, so "issued a token" is "signed somebody in and was given their consent". MCP clients register and authorize within a minute; a day is generous |
| Stopped being used | An unvetted client **not issued a token** for `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME` days (45) is deleted, refresh tokens and consents with it. Never shorter than a refresh token's idle lifetime and a day | Software that registers per installation leaves a client behind each time; an attacker can sign themselves in once to keep a client forever. Tied to the refresh token's idle lifetime, the purge never deletes a client that still holds a live refresh token: if none was issued for that long, none is alive. #15 rejected idle expiry for protected clients (an operator let them in); that stands |
| Recording the last use | `last_used_at` on the registration, written by the existing `MarkRegistrationUsed` in the same conditional `UPDATE` as `first_used_at`, at most **once a day** per client | The cost #15 avoided was a write per token. A day's granularity is one write per client per day, and the idle lifetime is in days |
| RFC 7592 for an unvetted client | As for a protected one: read, change, delete itself with its registration access token | Deleting itself is the hygiene we want. A change is held to the open policy (no `backchannel_logout_uri`) and drops consents as above |
| The actor | `Actor::application(client)` as today; the trail's `ClientRegistered` says `access: open` and names no token | Who let it in is "nobody", which is the fact worth recording |
| Discovery | `registration_endpoint` as today. Nothing says whether registration is open | No registered metadata says so (RFC 8414 §2). A client finds out by registering |

## 3. Settings

| Setting | Default | Range | Why |
|---|---|---|---|
| `CLAVIA_CLIENT_REGISTRATION` | `off` | `off`, `token`, **`open`** | `open`: anybody may register, and an initial access token still registers a vetted client |
| `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS` | 10 | 1–1000 | Open registrations made from one client address (an IPv6 /64) per window |
| `CLAVIA_CLIENT_REGISTRATION_OPEN_WINDOW` | 86400 s | 3600–604800 | The window those are counted in |
| `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED` | 10000 | 100–1000000 | Unvetted clients never used that may exist at once; past it, open registration is `503` |
| `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME` | 1 day | 1–30 | How long an unvetted client never issued a token is kept |
| `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME` | 45 days | 1–3650 | How long an unvetted client not issued a token is kept. `Settings::fromEnvironment()` refuses (exit 78) a value shorter than `CLAVIA_REFRESH_TOKEN_LIFETIME` plus a day |

The four `OPEN_*` settings are read whatever `CLAVIA_CLIENT_REGISTRATION` says, so unvetted clients
made before registration was closed are still purged. `clients:purge-unused` stays a daily job: the
lifetimes are in days for that reason.

## 4. Model

### Domain

- `Client\Registration\RegistrationAccess`, an enum: `Protected` (`protected`), `Open` (`open`).
  `isVetted()`: true for `Protected`. A later Client ID Metadata Document client would be a third
  case, unvetted too.
- `Client\Registration\ClientRegistration` gains `RegistrationAccess $access` and
  `?DateTimeImmutable $lastUsedAt`. Two named constructors replace the public one:
  `protected(ClientId, Digest, InitialAccessTokenId, now)` and `open(ClientId, Digest, now)`.
  `$initialAccessTokenId` stays nullable (a token may be deleted), so `access` is never inferred
  from it.
- `ClientRegistrationRepository` gains:
  - `markUsed()` becomes one statement setting `first_used_at` when null and `last_used_at` when null
    or more than a day old: `UPDATE … SET first_used_at = COALESCE(first_used_at, :now), last_used_at
    = :now WHERE client_id = :id AND (last_used_at IS NULL OR last_used_at < :now - interval '1
    day')`;
  - `countOpenNeverUsed(): int` (a partial index on `access = 'open' AND first_used_at IS NULL`);
  - `openNeverUsedSince(DateTimeImmutable)` and `openIdleSince(DateTimeImmutable)`, each a
    `list<ClientId>`; `neverUsedSince()` reads protected registrations only from now on.
- `ResourceServer` gains `bool $allowOpenlyRegisteredClients` (false), refused (`InvalidValue`) on a
  system API; `accepts(ClientRegistration|null)` answers whether a client so registered may hold its
  tokens (a client with no registration, or a vetted one, always may).
- `Consent\UserConsentRepository` gains `withdrawAllFor(ClientId)` (the consents of every person,
  for the RFC 7592 change of §2).
- Events: `ClientRegistered` carries the registration's access (it carries the token's id today);
  `ResourceServerChanged` names the new field when touched; the withdrawn consents travel in the
  existing `ClientChanged` (fields touched: `client_name`, `redirect_uris`), which `ConfigurationTrail`
  records; no new event type.

### Application

- `Clients\Registration\RegisterClientDynamically` takes the open policy
  (`OpenRegistration`: the mode, the quota, the ceiling) and branches on whether the request carried
  credentials (§5.1).
- `Clients\Registration\RegistrationQuota`: the two counts per client address, keyed by
  `ClientAddress::subject()` (an IPv4 address, or an IPv6 /64), through `AttemptCounter`.
- `RegistrationMetadata::read(array, RegistrationAccess)`: the open policy is the protected one
  without `backchannel_logout_uri`.
- `UpdateClientConfiguration` withdraws consents when the name or a redirect URI changes, in its
  transaction.
- `PurgeUnusedRegistrations` runs three passes: protected never used (as today), open never used,
  open idle. Each deletion is its own transaction and its own `ClientDeleted`, the system acting.
- `Clients\VettedClients` (one method, `isVetted(ClientId): bool`, true for a client with no
  registration): the question the authorization endpoint, consent, branding and the token
  endpoint ask, so none of them reads registrations itself.
- `OAuth2\ReadRequestedAccess` refuses an API that does not accept an unvetted client
  (`access_denied`, §5.2). `AuthorizationCodeGrant` and `RefreshTokenGrant` check it again.
- `OAuth2\Consent\DescribeConsent` adds `vetted`, `redirectHost` and `redirectIsLoopback` to
  `ConsentScreen`, the host taken from the redirect URI the held request carries.
- `Authentication\DescribeBranding` answers null for an unvetted client.

### Migration

`0055_open_client_registration.sql`:

- `client_registrations.access text NOT NULL DEFAULT 'protected' CHECK (access IN ('protected',
  'open'))`, with `CHECK (access = 'protected' OR initial_access_token_id IS NULL)`;
- `client_registrations.last_used_at timestamptz NULL`, filled from `first_used_at` for existing rows;
- a partial index `ON client_registrations (registered_at) WHERE access = 'open' AND first_used_at IS
  NULL`, and one `ON client_registrations (last_used_at) WHERE access = 'open'`;
- `resource_servers.allow_openly_registered_clients boolean NOT NULL DEFAULT false`, with a check
  that a system API keeps it false.

## 5. Flows

### 5.1 Registration

`POST /oauth2/register`, in order. Steps 1, 2 and 6 to 8 are today's.

1. Registration `off`: the route does not exist (`404`).
2. The client address (its /64 for IPv6) is counted, every request; past
   `CLAVIA_CLIENT_REGISTRATION_MAX_PER_ADDRESS`, `429` with `Retry-After`.
3. The request carries an `Authorization` header: the **protected** path of #15, whatever the mode.
   Anything but a usable initial access token as `Bearer` is `401 invalid_token`.
4. It carries none, and the mode is `token`: `401` with a bare `Bearer` challenge, as today.
5. It carries none, and the mode is `open`:
   1. the address's open registrations in the window reach
      `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS`: `429` with `Retry-After`;
   2. the metadata is read under the open policy (`400`, `invalid_client_metadata` for a
      `backchannel_logout_uri`, every other refusal as today);
   3. the unvetted clients never used number `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED` or more:
      `503` with `Retry-After: 3600` and `{"error": "temporarily_unavailable"}` (RFC 6749's code for
      it; RFC 7591 §3.2.2 lets the server use others), a warning logged, the metrics counting it;
   4. in one transaction: the client registered (`Client::register()`, `tpc_…`, no connections,
      PKCE required), its `ClientRegistration::open()`, `ClientRegistered` dispatched with the client
      as the actor; the address's open count incremented.
6. `201`, the answer of RFC 7591 §3.2.1 as today: the client secret (for a confidential client) and
   the registration access token, once. Nothing in it says the client is unvetted; the Management
   API does.

### 5.2 The authorization endpoint

Step 4 of `Authorize` (third-party applications and system APIs) gains a second refusal, before
anybody signs in: an **unvetted** client naming, in `audience`, an API that does not set
`allow_openly_registered_clients` is redirected with `access_denied` ("This API does not accept
applications that registered themselves"), with `state` and `iss`, as a third-party client naming
a system API is. Nothing else in the order changes: an unvetted client always meets the consent
screen (it is third-party), unless a consent on record covers the request.

The same check runs at code redemption (the code spent, `invalid_grant`) and at refresh
(`invalid_grant`, nothing spent): an API that stops accepting unvetted clients stops their tokens
at the next one.

### 5.3 The sign-in pages and the consent screen

- **Every page serving the request** (login, sign-up, second factor, passkey setup) wears this
  server's look: `DescribeBranding` answers nothing for an unvetted client.
- **The consent screen**, for an unvetted client, shows above the scopes:
  - "**Nobody has checked this application.** *{name}* is the name it gave itself. Allow it only if
    you started this sign-in yourself.";
  - "If you allow it, you will be sent to **{host}**." The host of the redirect URI the request
    carries, printed as the URL has it (an IDN in its A-label form, as `Url` keeps it), so a lookalike
    shows as one;
  - for a loopback redirect (`127.0.0.1`, `[::1]`), instead of the host: "It runs on this device.
    Any program on this device could be the one asking."

  **Allow** is not the button with focus: neither button is, so Enter does not decide for the person.
  Words from the catalogue (`consent.unvetted.*`), in every language, each value an argument.
- A vetted client's screen is unchanged.

### 5.4 Changing a registration (RFC 7592)

`PUT /oauth2/register/{client_id}` as today, then: for an unvetted client the open policy;
for every self-registered client, a change of `client_name` or of the set of redirect URIs withdraws
every consent given to the client, in the same transaction. The next request from each person meets
the consent screen again.

### 5.5 Purging

`clients:purge-unused` (daily, as today), in three passes:

1. protected registrations never used, older than `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME`;
2. open registrations never used, older than `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME`;
3. open registrations whose `last_used_at` is older than `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME`.

Each client is deleted as the Management API deletes one (its tokens, codes, consents, its
registration), one transaction and one `ClientDeleted` each. It prints the count of each pass. An
operator's client has no registration, so no pass reaches it.

### 5.6 The operator

- `GET /api/v1/clients/{id}` and the list show `registration.access` (`protected` or `open`). The
  list takes `?registration=open` to find them.
- An operator may change or delete an unvetted client like any other. Changing it does not vet it
  (§10, question 3).
- `PUT /api/v1/resource-servers/{id}` takes `allow_openly_registered_clients`; `422` at the field
  for a system API.

## 6. Interfaces

- **`docs/openapi/authorization-server.yaml`**: `registerClient`'s `security` gains the anonymous
  alternative (`{}`), its description the open path and its order; a `503` response
  (`RegistrationFull`); `ClientMetadata`'s `backchannel_logout_uri` says it is refused without an
  initial access token; the refresh and code refusals name the API's choice. The authorize
  operation's `access_denied` describes the new case. `AuthorizationServerContract` checks every
  acceptance answer as today.
- **`docs/openapi/management-api.yaml`**: `ClientRegistration.access`; `?registration=` on the
  clients list; `allow_openly_registered_clients` on resource servers, with what it means and why it
  is false by default; examples for each.
- **Discovery**: unchanged (`registration_endpoint` when registration is `token` or `open`).
- **Pages**: the consent screen's three sentences; no other page changes but for the branding it
  no longer shows. `AuthPagesEscapingTest` cases for the name and the host; `CatalogueTest`.
- **Guides**: `registering-clients.md` gains "Registering without a token": who may, the quota and
  the `503`, the expiry, what an unvetted client may reach and what people are shown;
  `scopes-and-roles.md` names `allow_openly_registered_clients`.
- **Metrics**: `clavia_client_registrations_total{access, outcome}` (`registered`, `refused`,
  `throttled`, `full`).
- **Dashboard** (clavia-dashboard, its own issue): an "openly registered" badge and filter on the
  clients list; the API switch.
- **Deployment kits and `docs/PRODUCTION.md`**: the new settings, and a paragraph on what `open`
  exposes and when to use it.

## 7. Security rules

- **An unvetted client never reaches a system API**: it is third-party (`tpc_…`, generated from no
  field of the request), refused before sign-in, at redemption and at refresh. A system API cannot
  set `allow_openly_registered_clients` (the domain and a database check).
- **An unvetted client reaches no API by default**: only one that says so, checked at every token.
- **No page before the consent screen names an unvetted client**, and the consent screen says it is
  unchecked, where the person will be sent, and when that is this device. Its name is the only
  thing it chose that anybody sees, and it is always next to the warning.
- **A consent is to a name and a destination**: a self-registered client that changes either is
  asked again.
- **An anonymous registrant makes this server call nobody**: no back-channel logout URI.
- **Rows are bounded**: per address (an IPv6 /64), in total for clients never used, and in time
  (a day unused, the idle lifetime after). The ceiling refuses new open registrations, never a
  sign-in.
- **A purge never takes a live refresh token by surprise**: the idle lifetime is longer than a
  refresh token's idle lifetime, checked when the settings load.
- **A presented initial access token is never ignored**: under `open`, a bad one is `401`, not an
  open registration.
- **Everything #15 promised holds**: PKCE, exact redirect URIs (https, or loopback literals for a
  public client, never `localhost`), no software statement, no machine or device grant, the
  operator's levers untouched, secrets shown once and kept as digests.

## 8. Tests

- **Unit**: `RegistrationAccess`; `ClientRegistration::open()` and `protected()`;
  `ResourceServer` refusing the flag on a system API and `accepts()`; `ClientAddress::subject()` for
  IPv4, IPv6 and an IPv4-mapped IPv6 address; `RegistrationMetadata` refusing
  `backchannel_logout_uri` when open only; `RegisterClientDynamically` over every step of §5.1 with
  doubles; `PurgeUnusedRegistrations`' three passes; the settings' cross-check of the idle lifetime.
- **Contract** (double and PostgreSQL): `markUsed()` writing at most once a day;
  `countOpenNeverUsed()`; the two open purge queries; the database checks (a system API's flag, an
  open registration with a token id).
- **Acceptance** (`OpenClientRegistrationTest`):
  - `open`: a client registers with no token, signs a person in through the consent screen and
    gets a token; the same with a token gives a protected client; a bad token is `401`;
  - `token`: no token is still `401`;
  - **an unvetted client is refused the Management API** at `/oauth2/authorize` with `audience`, and
    another API until it allows unvetted clients; switching it off refuses the next refresh;
  - the quota (`429`), the /64 counted as one, the ceiling (`503`, protected registration still
    working);
  - the login page shows no application name; the consent screen shows the warning, the host, the
    loopback sentence, in every language;
  - an RFC 7592 rename withdraws the consent; a change of `dpop_bound_access_tokens` does not;
  - `clients:purge-unused`: an unvetted client unused after a day goes, one used and idle past the
    lifetime goes, one used within it stays, a protected client unused for a day stays.
- **Pages and documents**: `AuthPagesEscapingTest`, `CatalogueTest`, `OpenApiExamplesTest`,
  `AuthorizationServerCoverageTest`, `ManagementGuidesTest`, `DeploymentKitTest` (the settings in
  the kits).

## 9. Slices

Ordered so `main` never holds an open endpoint without its safeguards.

1. **Unvetted clients.** `RegistrationAccess`, the migration, `VettedClients`;
   `allow_openly_registered_clients` (domain, Management API, guide); the refusals at authorize,
   redemption and refresh; no branding; the consent screen's warning, host and loopback sentence;
   consents withdrawn by an RFC 7592 rename or redirect change. *Done when* a client whose
   registration is marked open (a fixture) reaches no system API, no API that does not allow it, is
   never named on a sign-in page, is named with the warning on the consent screen, and is asked
   again after renaming itself.
2. **Expiry.** `last_used_at` and the once-a-day `markUsed()`; the two open passes of
   `clients:purge-unused`; `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME`,
   `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME` and the cross-check. *Done when* an unvetted
   client never used is deleted after a day, one idle past the lifetime is deleted with its tokens,
   and no protected or operator's client is touched.
3. **Open registration.** `CLAVIA_CLIENT_REGISTRATION=open`; §5.1 with the quota, the /64, the
   ceiling and its `503`; the open metadata policy; the authorization server's document; the
   Management API's `registration.access` and filter; the metric; the guide, the kits and
   `docs/PRODUCTION.md`. *Done when* software with no token registers, signs a person in after the
   warning, and cannot reach the Management API; and every refusal of §5.1 is covered.
4. **Dashboard** (clavia-dashboard): the badge, the filter, the API switch. *Done when* an operator
   finds the openly registered clients and opens an API to them without the shell.

Each slice updates `CLAUDE.md` (*Dynamic client registration*, the security invariants) and the
changelog for what it built; the first sets this document to **agreed**.

## Open questions

1. **RFC 8707 `resource`.** MCP clients send `resource`, never `audience`, and Clavia ignores it, so
   they get a token for no API that their MCP server must refuse. *Recommendation:* a separate issue,
   before or with slice 3: read `resource` at the authorization and token endpoints as a second
   spelling of `audience` (one value, exactly an API's identifier, `invalid_target` otherwise; both
   present and different, `invalid_request`). Without it, `open` brings no MCP client anything.
2. **Client ID Metadata Documents.** MCP's current revision prefers them and deprecates RFC 7591.
   They make no row until a client is used, need no quota per address, and give the consent screen a
   domain the client proved it controls. They cost an outbound fetch at every authorization request
   from an unknown client (through `OutboundUrlPolicy`, cached), with its SSRF and availability
   questions. *Recommendation:* agree this design for the clients that only speak RFC 7591, and give
   metadata documents an issue and a design of their own, reusing "unvetted" (a third
   `RegistrationAccess`), the API's switch and the consent screen from slice 1.
3. **Vouching.** Should an operator be able to mark an unvetted client as checked (its branding
   shown, the warning gone, every API's default applying)? *Recommendation:* not now. An operator who
   trusts the software can register it themselves, or give it an initial access token; a vouch would
   be one more state whose meaning must hold everywhere "unvetted" is read.
4. **`localhost` redirect URIs.** Some MCP clients register `http://localhost:{port}/…` and will be
   refused. *Recommendation:* keep refusing (RFC 8252 §8.3: the name can resolve elsewhere); the
   refusal names the rule, and the clients that also accept `127.0.0.1` work. #82 (any port on a
   loopback literal) is what makes those clients comfortable, and is worth taking with slice 3.
5. **The defaults.** Ten open registrations a day per address, 10,000 unused at once, a day unused,
   45 days idle. *Recommendation:* as written; each is a setting, and the ceiling's `503` is logged so
   an operator sees a flood rather than guessing at one.

## 11. As built

What the slices settled differently from the sections above, so the code and this document agree.

Slice 1, unvetted clients:

- **`ClientRegistration` keeps its constructor**, with `access` a parameter defaulting to `protected`,
  rather than two named constructors (§4): every existing registration is protected, and the open one
  comes with slice 3.
- **The migration is `0056`** (`0055` went to the passkey offer); it holds `access` and the API's
  switch only. `last_used_at` and the purge's indexes come with slice 2.
- **A system API refuses the switch with `409`**, as it refuses every other change it cannot take
  (`SystemApiProtected`), not `422` (§5.6).
- **The second-factor and enrolment pages leave the name out too** (§5.3 named the branding): they
  print the application's name, which an unvetted client chose itself.
- **`UserScope` holds the check for every grant** (§4 named the code and refresh grants): it is where
  both, and the device grant, already ask what a token may carry.
- **`ClientRegistered` names the access with slice 3**, when an open registration first happens.

Slice 3, the open endpoint:

- **The handler tells the use case whether the request carried credentials at all**: a token in the
  DPoP scheme names no initial access token, and is refused rather than read as none.
- **`OpenRegistration` holds the mode and the two bounds** the use case reads; `RegistrationAddress`
  the /64 rule, for both counts.
- **The metric is counted by the handler**, which knows how each request ended; a refusal is counted
  under the access the request asked for (`open` without credentials, `protected` with).
- **Kits**: `deploy/compose/env.example` names the setting and the bounds, commented; the chart takes
  them as any other `env` value.

