# Design: passkey policies

**Status:** agreed · **Date:** 2026-12-05 · **Issue:** clavia-auth/clavia#8 ·
**Specifications:** WebAuthn Level 3 (§5.1.3 conditional mediation at creation, §5.4.7 attestation
conveyance, §7.1 registering a credential), OpenID Connect EAP ACR Values 1.0 (`phr`, `phrh`),
OpenID Connect Core 1.0 (§3.1.2.1 `acr_values`, §3.1.2.6 errors), OpenID Connect Core Error Code
`unmet_authentication_requirements` 1.0, RFC 9470 (step-up), RFC 8176 (`amr`), NIST SP 800-63B
§6.1.2.1 (binding an additional authenticator)

Phase 3 of `docs/design/passkeys.md` (§14), on the levels of `docs/design/mfa-policies.md`.

## 1. Summary

Passkeys exist (phases 1 and 2) and a person may use one. Nothing lets an operator *ask* for
one. `acr_values=phr` already demands a phishing-resistant sign-in, but only a relying party can
send it, and somebody without a passkey is then refused (`unmet_authentication_requirements`)
with no way to get one on the spot.

This design adds three things, each owned by what it is about:

- **Requiring a passkey**, per application and per API: `mfa_policy` gains a third value,
  `phishing_resistant`, the `phr` level as a floor. A person without a passkey makes one on the
  way, as a person without a second factor already enrols one under `required`.
- **Offering a passkey**, per connection: after a sign-in without one, a pool or the `email`
  connection may offer to make one, once in a while, always skippable.
- **Accounts without a password**: a pool account that holds a passkey may remove its password.

It also settles what stays as it is: attestation (`none`), and with it no `phrh` level and no
allow-list of authenticators.

### Goals

- An operator can require a phishing-resistant sign-in for an application or an API, the
  Management API included, and nobody is locked out the day the policy is turned on.
- People move to passkeys without an operator writing to them: the sign-in pages offer one.
- A person who signs in with a passkey can stop having a password to steal.
- Every answer the issue asks for is recorded here with the alternatives rejected.

### Not in scope

- **Attestation**, `phrh`, and allow-lists by AAGUID: unchanged from `passkeys.md` (§10,
  question 1).
- **A policy per role.** An API that needs more for some of its operations says so itself, with
  RFC 9470's challenge, which is what the challenge is for.
- **A pool that forbids passwords**, and signing up with a passkey instead of a password: the
  `email` connection is already the population without passwords (§2, §10 question 4).
- **A link that ends in a passkey** (an invitation or a reset that makes a passkey rather than a
  password), and operators removing somebody's password.
- **Conditional create** (WebAuthn Level 3 §5.1.3): rejected in §2.
- Trusting an external provider's passkeys (`amr` or `acr` from an OIDC or SAML connection): an
  external sign-in is one factor here, as today.

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Where a requirement lives | On the **application** and on the **API**, as `mfa_policy` does today. Required on either is required | A level is demanded for what is accessed. Both already carry `mfa_policy`, the authorization endpoint already builds one requirement from them (`withMinimum()`), and `mfa-policies.md` §2 left "a choice of levels per client" to this phase. Per connection and per role: the next two rows |
| How it is written | `mfa_policy: phishing_resistant`, a third value beside `optional` and `required` | One floor, one field. A separate `passkey_policy` would make four combinations of three meanings (`phr` already meets MFA), and two fields to keep in step. The name is the level's (`phr`, "phishing-resistant"), what the tokens' `acr` and RFC 9470's challenge say, and it stays true if another such method ever exists. Entra and Okta name the same strength the same way |
| Per role | **No** | A role is what somebody may do at an API; the API knows which of its operations need more and answers `insufficient_user_authentication` (RFC 9470 §3), which `acr_values=phr` then satisfies here. A floor per role would be decided after sign-in, from data the consent and the device pages do not have, to do what the resource server can already do. The Management API, the one place where "administrators need a passkey" matters to this server, has its own `mfa_policy` |
| Per connection | **Not the requirement** (§10, question 2); the *offer* is per connection | "Everyone in this pool" is a statement about people, not about access, and an application's policy already covers every pool it enables. `withMinimum()` composes, so a pool's floor can be added later without changing anything decided here |
| An account without a passkey | **Makes one on the way** (§5.2), then answers the request with it | Refusing would lock out every account without a passkey the day the policy is turned on. It is what `required` does for a second factor (`mfa-policies.md` §5.3) |
| Who may enrol on the way | A session already at the MFA level; or an account with **no** second factor and a **verified address**. A person holding an authenticator app proves it first (a step-up to MFA), then enrols | Never easier than the account page, where adding a passkey takes a recent sign-in that asked every factor the account holds. From one factor it is trust on first use, as MFA's enrolment is: limited to a verified address, recorded, and mailed to the owner. NIST SP 800-63B §6.1.2.1 asks for a sign-in at the level the new authenticator will serve; from one factor this falls short, knowingly, and §7 says what bounds it |
| What the new passkey proves | **Nothing yet**: the browser goes back to the request, whose step-up asks for the passkey just made. One more touch | With attestation `none` a registration carries no signature by the new key: only an assertion proves possession. `mfa-policies.md` §11 settled the same for MFA |
| Recovery | A recovery code **never reaches `phr`** (unchanged: it adds `mfa` alone). Somebody who lost their passkey signs in with what is left (a password and a recovery code), and adds a passkey from the step-up page (§5.3) | A recovery code is a recovery procedure, not a factor (#299). Letting one stand for a passkey would make "phishing-resistant" mean "or ten digits typed into any page" |
| `CLAVIA_PASSKEY_SATISFIES_MFA` | Unchanged, and no special case | The level is worked out from `amr`. On, a verified passkey is `phr` in one gesture. Off, a passkey alone is one factor and reaches no level; a password or an app's code with it reaches `phr`, and a policy asks for exactly that |
| The last way in | Unchanged: a policy never stops somebody removing their passkeys | A policy is decided per request, at the authorization endpoint. An account's factors are its person's; removing the last passkey means enrolling again at the next request that asks |
| Passkeys off | `phishing_resistant` is refused when set (`422`), and fails closed if passkeys are turned off later (`unmet_authentication_requirements`) | A policy nobody can meet is an outage written as a setting |
| "Prefer a passkey" | **An explicit, skippable page** after sign-in, not a conditional create (§10, question 3) | Conditional create makes the passkey silently when the browser's password manager has just filled this account's password, without user verification and possibly without presence (§7.1 excuses the UP flag for it). Here a passkey is also a second factor: a silent one would turn on a second factor for somebody who never saw recovery codes, and would need the rule "registration needs user verification" (`passkeys.md` §12) relaxed. It also exists in some browsers only. A page with one button uses the ceremony already built, shows the codes, and works wherever passkeys do |
| Where the offer is switched | `offer_passkeys` on a **pool** or the **`email` connection**, off by default | The offer is about how a population's accounts are protected, like `allow_sign_up` and `require_verified_email`. An account from Google or an enterprise directory is protected there, and is not nagged here. Nothing changes for existing deployments |
| Where the offer is decided | At the **authorization endpoint**, as one more outcome (§5.4), never by a sign-in page | "Decide once whether the person must be seen" stays in one place: `prompt=none` is never interrupted, a required enrolment wins over an offer, and the request is resumed, not replayed. A hook after each first factor would be five places, blind to the requirement |
| How often | Once per account per `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS` (30), counted when the page is shown | Asking at every sign-in teaches people to dismiss it. Per account, not per browser: synced passkeys are the common case, and a cookie would be one more thing on the sign-in origin |
| A browser that cannot make one | Sees the same page with only **Continue** | The module decides nothing and the server cannot know. A capability hint would have to ride every form and every challenge between the login page and the session. A rare old browser sees one extra click a month |
| Accounts without a password | They exist: the **`email` connection** (created at first sign-in, never a password, may hold passkeys). This phase adds the offer there, and lets a **pool account remove its password** | The `email` connection is the passwordless population, with its recovery already built (the mailbox, then the second factor). A pool is "accounts with passwords" by definition; one that forbade them would be a second `email` connection with a different way back |
| Who removes a password | The person, from a session that **signed in with a passkey** within `CLAVIA_PASSKEY_REAUTH_WINDOW`. Never an operator, never a link | A passkey listed is not a passkey that works: the session proves the way in that will remain. The last-way-in guard (`passkeys.md` §17) then protects that passkey |
| Getting a password back | The reset link, as for an account an operator created without one | Nothing new to build, and a mailbox alone is still not a way in: an account holding a passkey is asked for it, or a recovery code, after the new password |
| Attestation | **`none`, unchanged**; no `phrh`, no allow-list (§10, question 1) | The maintainer's decision; the recommendation and what the reversal would cost are in §10 |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS` | `30` | Days before an account that was offered a passkey is offered one again (`#[Range(1, 365)]`). Which connections offer is theirs to say (`offer_passkeys`) |

Nothing else: the policies are data, written through the Management API.

## 4. Model

### Domain

- `Authentication\MfaPolicy` gains `PhishingResistant = 'phishing_resistant'`, and `level()`
  answers `AuthenticationLevel::PhishingResistant` for it. `Client` and `ResourceServer` are
  untouched: they hold an `MfaPolicy`.
- `Connection` gains `offersPasskeys` (default false), refused (`InvalidValue`) on anything but a
  database or passwordless connection; `switched()` takes it.
- `Authentication\LoginState` gains `?PasskeySetup $passkeySetup` (enum: `Required`, `Offered`):
  why a held request is waiting at the passkey page, so the page's wording and its **Not now**
  come from the server, never from the URL.
- `Identity\User::removePassword(DateTimeImmutable $now)`: the hash becomes null. Refused
  (`LogicException`) for an account that has none: the use case checks first.
- Events: `Identity\Event\PasswordRemoved` (the account), beside `PasswordReset` and recorded
  like it by `DirectoryTrail`, as `user.password_removed`. A changed policy or connection is
  already announced
  (`ClientChanged`, `ResourceServerChanged`, `ConnectionChanged`, the fields touched). The offer
  announces nothing: showing a page is not a change.

### Application

- `Mfa\BeginEnrolmentOnTheWay` answers for both levels: what it does today when the requirement
  accepts MFA; a passkey alone when it does not (§5.2). It records `PasskeySetup::Required` on
  the login state it opens.
- `Mfa\BeginStepUp` is asked a second time by its callers, for the MFA level alone, when nothing
  the person holds reaches the requirement and their session is one factor (§5.1).
- `OAuth2\Authorize\Authorize` gains the outcome `PasskeyOffered` (§5.4), decided by
  `Passkey\OfferPasskey`: the conditions, and the count (an `AttemptCounter` namespace of its
  own, as `EmailSendLimit` has: one per account per interval).
- `Passkey\DescribePasskeySetup`: what the passkey page shows for a held request (the
  application's name, required or offered).
- `Passkey\CompletePasskeyRegistration`, for a held request (`Required` or today's MFA
  enrolment), mails the owner the notice an authenticator app's enrolment already mails
  (`SendAccountLink::secondFactorEnrolled()`). `mfa-policies.md` §7 promised it for both, and
  only the app's was built.
- `Account\RemovePassword` (§5.5): `PasswordRemoved | SignInAgain | PasswordKept` (the reason).
- `Management\Clients\{RegisterClient, UpdateClient}` and `Management\ResourceServers\{…}` refuse
  `phishing_resistant` when passkeys are off (they receive that as a constructor argument).

### Migrations

Each with the slice that needs it (§9).

- `0054_phishing_resistant_policy.sql`: `ck_oauth2_clients_mfa_policy` and
  `ck_resource_servers_mfa_policy` are replaced by checks that accept `phishing_resistant`.
- A later one: `connections.offer_passkeys boolean NOT NULL DEFAULT false`, with a check that
  only a `database` or `passwordless` connection sets it.

Nothing is stored for the offer but its count in Redis, and nothing for a removed password but
the null it leaves.

## 5. Flows

### 5.1 The authorization endpoint

The fixed order of `Authorize` changes at step 5 and gains one stop after step 6.

**Step 5**, a session that falls short of the requirement (`acr_values`, with the client's and
the API's policies as a floor), in order:

1. `prompt=none`: `interaction_required`, as today.
2. A factor the person holds reaches a level the requirement accepts: step-up, as today. For
   `phr` that is a passkey.
3. **New.** The requirement asks for more than MFA, the session is one factor, and the account
   holds an authenticator app: a step-up to the MFA level, back to the same request. The
   endpoint decides again with the session raised, and goes on to 4. A person climbs with what
   they hold before they enrol more.
4. Enrolment on the way: MFA's, as today, when the requirement accepts MFA; otherwise **a
   passkey** (§5.2).
5. Anything else: `unmet_authentication_requirements`. That is now: passkeys off, or an account
   with no second factor and an unverified address.

**After step 6 (roles), before consent: the offer** (§5.4).

### 5.2 Making a passkey on the way

`BeginEnrolmentOnTheWay` opens one when passkeys are on, the requirement is not met by MFA, the
account is active, holds no passkey and is under the limit, and either the session is at the MFA
level or the account has no second factor and a verified address.

1. The request is held behind a login state marked `Required`, and the browser goes to
   `GET /auth/passkeys/setup?state=…`: "*Application* asks you to sign in with a passkey", what a
   passkey is in one sentence, one button. No **Not now**.
2. The button posts to `POST /auth/passkeys/new` with the `state`, the route and the ceremony of
   `passkeys.md` §6.1 as built: user verification required, the session's sign-in within
   `CLAVIA_PASSKEY_REAUTH_WINDOW` or the person signs in again first and comes back.
3. `CompletePasskeyRegistration` saves the passkey, shows recovery codes when it is the account's
   first second factor, and mails the notice. The codes page leads back with
   `POST /auth/mfa/enroll/continue`.
4. The request is decided again: the person now holds a passkey, so item 2 of step 5 asks for
   it, and the session reaches `phr`.

A sign-in through Google, a SAML connection or an emailed code follows the same path: the level
is `amr`'s, whatever the first factor was.

### 5.3 A lost passkey

Somebody whose passkeys are gone signs in with what is left: a password, then a recovery code
(`/auth/mfa?recovery=1`), which makes an MFA session. At a request that needs `phr`, item 2 of
step 5 still asks for a passkey, since the account lists some. The step-up page therefore
carries, for a session at the MFA level and a challenge only a passkey can answer, a link:
"Can't use your passkey? Add a new one". It posts (`POST /auth/mfa/passkey/new`, CSRF) and
`BeginEnrolmentOnTheWay` opens the setup of §5.2 for the challenge's request, the "holds no
passkey" condition aside. The lost passkeys stay listed until the person removes them, which an
account at `CLAVIA_PASSKEY_MAX_PER_USER` does first, on the account page.

Somebody with no password and no passkey left cannot sign in at all: the reset link gives a
password (then the recovery code is asked), or an operator helps. That is today's answer for a
passkey-only account, unchanged.

### 5.4 The offer

After roles and before consent, `OfferPasskey` holds the request (a login state marked
`Offered`) and sends the browser to `GET /auth/passkeys/setup?state=…` when **all** of these
hold:

- passkeys are on, and the request may show a page (not `prompt=none`);
- the session came through the account's own connection, a pool or `email`, and that connection
  has `offer_passkeys`;
- the session signed in within `CLAVIA_PASSKEY_REAUTH_WINDOW` (it could make a passkey now) and
  not with a passkey;
- the account holds no passkey;
- the account was not offered one in the last `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`.

The offer is counted when the outcome is decided, so the resumed request passes. The page says
what a passkey gives ("sign in with your fingerprint, face or screen lock"), with **Create a
passkey** (as §5.2, steps 2 and 3) and **Not now** (`POST /auth/mfa/enroll/continue`, straight
back to the request). Where the module finds no support, **Create a passkey** stays hidden and
**Not now** reads **Continue**.

An accepted offer makes a passkey like any other: it signs in by itself from then on, and it is
the account's second factor after a password, which is why the recovery codes follow.

Device approval offers nothing: the person is there to type a code for another device.

### 5.5 Removing a password

`/auth/passkeys` shows, to a pool account that has a password and at least one passkey: "Sign in
with passkeys only", and **Remove my password** (`POST /auth/password/remove`, CSRF).
`RemovePassword` decides:

1. passkeys are on, the account is in a pool, has a password and holds a passkey, or
   `PasswordKept`;
2. a passkey must be able to sign this account in: with `CLAVIA_PASSKEY_SATISFIES_MFA` off, the
   account also needs its authenticator app, or `PasswordKept`;
3. the session signed in **with a passkey** (`amr` holds `hwk` or `swk`) within
   `CLAVIA_PASSKEY_REAUTH_WINDOW`, or `SignInAgain`: the login page, and the account page says
   to use the passkey;
4. in one transaction: `User::removePassword()`, saved, `PasswordRemoved` dispatched.

Reset links mailed before die with the password they were issued against (`AccountLink`'s
fingerprint). Other sessions stay: removing a password is tidying, not an incident. Password
sign-in then answers `CredentialsRejected`, as for any account without one, and "forgot
password" mails a link that sets a new one.

### 5.6 Device approval and the Management API

- `DecideDeviceRequest` builds the same requirement and takes items 2 to 4 of step 5 (§5.1)
  through the same use cases, returning to `/auth/device?user_code=…`.
- The Management API set to `phishing_resistant` answers a person's weaker token with
  `insufficient_user_authentication` and `acr_values="phr"`: `AuthenticateManagementCaller`
  already reads the level from the policy. The dashboard sends the person back with it, and
  §5.1 does the rest.

## 6. Interfaces

- **Management API** (`docs/openapi/management-api.yaml`):
  - `mfa_policy` on clients and resource servers takes `phishing_resistant`. Its description says
    what each value demands, that somebody without a passkey makes one on the way, and that
    setting it while passkeys are off is `422` at `/mfa_policy`.
  - connections gain `offer_passkeys` (boolean, default false), read and written like
    `allow_sign_up`; `422` at `/offer_passkeys` for any connection but a pool or `email`.
  - the audit event type `user.password_removed`. `has_password` on a user already says the rest.
  - Dynamic registration still ignores `mfa_policy`: it is the operator's.
- **Pages**: `GET /auth/passkeys/setup` (two wordings, by the login state); the step-up page's
  link and `POST /auth/mfa/passkey/new`; the section and `POST /auth/password/remove` on
  `/auth/passkeys`. The setup page loads `passkeys.js` only to reveal its button; the ceremony
  page is the existing one. Words in every language of the catalogue; every new variable an
  `AuthPagesEscapingTest` case.
- **Discovery and the authorization server's document**: unchanged. `phr` is advertised already,
  and `unmet_authentication_requirements` and `interaction_required` are authorize's refusals
  already.
- **Guides**: `errors.md` ("Stepping up") names `phr`, the policy value that asks for it, and the
  passkey made on the way.
- **Dashboard** (clavia-dashboard, its own issue): the third value of the policy on the
  application and API pages, the switch on a pool and on `email`.
- **SDKs**: nothing. `acr_values` and RFC 9470's challenge already pass through them.

## 7. Security rules

- **A policy never claims more than happened.** `phishing_resistant` is met by a session whose
  `amr` holds a passkey's method and `mfa`, and by nothing else: not a recovery code, not an
  enrolment, not an operator.
- **It says how this sign-in was made, not who enrolled the passkey.** Somebody holding a
  stolen password of an account with no second factor can make their own passkey on the way,
  exactly as they can enrol their own authenticator app today. The bounds are MFA's: a verified
  address only, the registration recorded (`passkey.registered`), the owner mailed outside the
  send limit. An account that already holds a factor is never in that position: its factor is
  asked first.
- **Enrolment on the way is never easier than the account page.** Same ceremony, same recent
  sign-in, user verification required; the held request adds a destination and nothing else.
- **A new passkey proves nothing until it signs.** The session is raised by an assertion, never
  by a registration.
- **The offer changes nothing unless accepted, and cannot be pushed.** It is an outcome of the
  authorization endpoint for the browser's own session; making the passkey takes a click on this
  origin, a CSRF token and user verification. It gives nobody anything `/auth/passkeys` does not
  already give them.
- **The offer says nothing about anybody.** It comes after sign-in; no page before it differs
  for an account with or without a passkey.
- **A password is removed only by the passkey that replaces it**: a session that just signed in
  with one. Not by a link, an operator, or a session that typed the password it is about to
  remove.
- **A policy nobody can meet fails closed**: refused when written, and
  `unmet_authentication_requirements` if passkeys go away after.
- **Policies narrow, never widen** (`mfa-policies.md` §7), and the AAGUID is still never a reason
  to refuse a passkey (`passkeys.md` §12).

## 8. Tests

- **Unit**: `MfaPolicy` and its level; `AuthenticationRequirement` with a `phr` floor under each
  `acr_values`; `Connection` refusing `offer_passkeys` by strategy; `User::removePassword()`;
  `BeginEnrolmentOnTheWay` over every row of §5.2's rule; `OfferPasskey` over every condition of
  §5.4; `RemovePassword` over §5.5.
- **Acceptance** (`PasskeyPolicyTest`, with `SoftwareAuthenticator`):
  - a `phishing_resistant` client, a person with a passkey signed in by password: step-up, a
    code, `acr: phr`;
  - the same policy on the API, and through the device flow;
  - no passkey, no second factor, verified address: setup page, passkey, one more touch, a code;
    the owner is mailed;
  - an authenticator app only: its code first, then the setup page;
  - an unverified address, passkeys off, `prompt=none`: each refusal of §5.1;
  - a recovery code never answers a `phr` step-up; the lost-passkey link does, for an MFA
    session only;
  - the Management API at `phishing_resistant` challenges with `acr_values="phr"`;
  - `422` for the policy with passkeys off, and for `offer_passkeys` on an OIDC connection.
- **Acceptance** (`PasskeyOfferTest`): offered once after a password sign-in and after an
  emailed code; not again within the interval; never with `prompt=none`, after a passkey sign-in,
  to an account holding one, through an external connection, or at device approval; **Not now**
  resumes the request untouched; a required enrolment wins over the offer.
- **Acceptance** (`RemovePasswordTest`): removed after a passkey sign-in; refused after a
  password sign-in; password sign-in then rejected like a wrong one; an old reset link dead; a
  new one gives a password back and the passkey is then asked; `user.password_removed` in the
  trail.
- **Integration**: the connection repository keeps `offer_passkeys`; the migrations' checks
  refuse what the domain refuses.
- **Pages and contract**: `AuthPagesEscapingTest`, `CatalogueTest`, `OpenApiExamplesTest`,
  `ManagementGuidesTest`, `AuditTrailsTest` (the new event).

## 9. Slices

1. **The phishing-resistant policy.** `MfaPolicy::PhishingResistant`; the migration's checks; the
   contract and the guides; the `422` with passkeys off. *Done when* a client or an API set to it
   takes a person in only at `phr`: a passkey holder steps up, device approval and the
   Management API's challenge included, and everybody else is refused as `acr_values=phr`
   refuses today.
2. **A passkey on the way.** Item 3 of step 5 (§5.1); `BeginEnrolmentOnTheWay` for `phr`;
   `LoginState::$passkeySetup`; `/auth/passkeys/setup` (required); the notice mail for a passkey
   made with a held request; the lost-passkey link. *Done when* a person without a passkey asked
   for `phr` makes one and reaches the application, a person holding an app proves it first, a
   person who lost their passkey adds one after a recovery code, and every refusal of §5.1 is
   covered.
3. **Offering a passkey.** `offer_passkeys` on connections (migration, contract, guide);
   `OfferPasskey` and the `PasskeyOffered` outcome; the setup page's offered wording;
   `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`. *Done when* a pool or `email` with the switch on offers
   a passkey once per interval after a sign-in without one, and every condition of §5.4 holds.
4. **Removing a password.** `User::removePassword()`, `RemovePassword`, the account page,
   `PasswordRemoved` and its trail. *Done when* a person signed in with a passkey removes
   their password, cannot sign in with it any more, and gets one back only through a reset link.
5. **Dashboard** (clavia-dashboard): the policy's third value, the connection's switch. *Done
   when* an operator sets both from the dashboard, and an administrator asked for `phr` by the
   Management API is sent to step up or to make a passkey, and comes back.

Each slice updates `CLAUDE.md` and the changelog for what it built; the first sets this document
to **agreed**.

## 10. Open questions

1. **Attestation, `phrh` and allow-lists.** The issue makes this the maintainer's decision.
   *Recommendation:* keep `none` in this phase, and give verified attestation an issue and a
   design of its own if a deployment needs it. What it would take:
   - asking for `direct` attestation and verifying the statement (the library reads the formats
     and the FIDO Metadata Service) against trust roots this server fetches, verifies, caches
     and refreshes: a new outbound dependency in the registration path, with its failure mode;
   - a verified-hardware fact on the passkey, and on sessions, codes and tokens too: a level is
     worked out from `amr`, and RFC 8176 has no value for "attested", so `phrh` cannot be
     derived as `phr` is;
   - reversing two rules of `passkeys.md` §12 ("no attestation, no tracking", "the AAGUID is
     never a reason to refuse") for the deployments that turn it on.

   And what it would give: the passkeys people actually hold (Apple's, Google's, a password
   manager's) send no attestation, so `phrh` and an allow-list serve only deployments that hand
   out security keys. Nothing here closes the door: the policy is a level, and `phrh` would be
   its fourth value.
2. **A floor on a pool as well** ("everyone in `staff` signs in with a passkey, whatever the
   application")? The issue's first version said per connection. *Recommendation:* not now. It is
   one more `withMinimum()` at step 5, decided after sign-in, and can be added without touching
   what is here; an application's policy covers the need until one application serves two
   populations that must differ.
3. **An explicit page rather than conditional create** (§2)? The issue names conditional create.
   *Recommendation:* the page. If silent upgrades are wanted later, they need a passkey that is
   not yet a second factor until its owner has seen recovery codes, which is a change to phase
   1's model, not to this one.
4. **A pool that forbids passwords.** *Recommendation:* not built. `email` with `offer_passkeys`
   is that population: no password ever, a passkey after the first sign-in, the mailbox and the
   second factor as the way back. If a second such population is needed, the question is whether
   `email` stays the only passwordless connection, not whether pools lose their passwords.

## 11. As built

What the slices settled differently from the sections above, so the code and this document agree.

Slice 2, a passkey on the way:

- **One service orders the climb** (§4, §5.1): `Mfa\AskForStrongerSignIn`, for the authorization
  endpoint and for device approval, rather than each caller asking `BeginStepUp` twice. It
  answers a `StrongerSignIn` (a step-up, an enrolment or a passkey setup, and its handle), which
  `Authorize` turns into `StepUpRequired`, `EnrolmentRequired` or the new `PasskeySetupRequired`.
- **An authenticator app's code is asked first only where a passkey is then within reach**
  (item 3 of step 5): passkeys on, the account active and holding none. With passkeys off the
  request is `unmet_authentication_requirements` at once, not after a code that led nowhere.
- **`PasskeySetup` has one case, `Required`**, until the offer adds its own.
- **No `Passkey\DescribePasskeySetup`**: `DescribeEnrolmentOnTheWay` already describes a held
  request for the enrolment pages, and now says why it waits (`EnrolmentOnTheWay::$passkeySetup`).
- **The setup page runs no script**: its button posts to `POST /auth/passkeys/new`, and the page
  that makes the passkey is the one that loads the module, as before.
- **A handle that names nothing** at `/auth/passkeys/setup` is the "sign-in expired" answer of the
  login page, the application's `initiate_login_uri` included; one held for something else, or
  none, goes to the account's passkeys.
- **Signing in again comes back to the page that held the request** (§5.2, step 2), for the
  passkey page and for the two-factor settings of MFA's enrolment on the way alike, and the login
  page offers the application's connections. Before, it ended on the account's passkeys and the
  request was lost.
- **The notice is a mail of its own** (`mail.passkey_added`, `Mfa\EnrolmentNotice`), not the
  authenticator app's, whose words name an app. It is sent after the passkey is saved, to a
  verified address only: a session that gave every factor may make a passkey from an unverified
  one, and that address may be a stranger's.
- **Somebody who may not replace a passkey** (a one-factor session, an account at its limit) is
  sent to `/auth/passkeys`, where one can be removed, rather than told so on the step-up page.

Slice 4, removing a password:

- **A session that typed the password cannot remove it, even with a passkey after it** (§5.5,
  step 3): `amr` must hold `hwk` or `swk` and not `pwd`. §5.5 asked for the passkey; §7 forbids
  "a session that typed the password it is about to remove", which a password then a passkey as
  second factor is. The stricter reading wins: such a person signs in again with the passkey.
- **A deactivated account is never offered it**, and the rule (`PasswordRemovalRule`) is one
  class for the page and the use case.

Slice 3, the offer:

- **`OfferPasskey` is two steps, `isDue()` then `hold()`**: the request to resume is built only
  once the offer is made, since building it spends and pushes again a pushed request.
- **The interval is counted with the `AttemptCounter`** under `passkey-offer:<account>`, the
  window being the interval: no table, as §4 said.
- **An accepted offer mails no notice** (§7 is about a passkey a request demanded): it gives
  nothing the account's own passkey page would not, which mails nothing either.
- **Only a pool can be created offering passkeys**: the `email` connection is built in, and is
  switched with `PATCH`.

