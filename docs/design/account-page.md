# Design: the account page

**Status:** proposed · **Date:** 2026-12-15 · **Issue:** clavia-auth/clavia#26 ·
**Specifications:** OWASP ASVS 4.0.3 (V2.1.6 a password change asks for the current password,
V2.2.3 notices after a change to how one signs in, V3.3.3 other sessions ended after a password
change, V3.3.4 a person sees and ends their own sessions after signing in again), NIST SP 800-63B
§5.1.1.2 (choosing a password), OpenID Connect Back-Channel Logout 1.0, RFC 8176 (`amr`)

Builds on `docs/design/self-service-accounts.md` (links, mail, the send limits), `docs/design/passkeys.md`
and `docs/design/passkey-policies.md` (the passkey and two-factor pages, the recent sign-in).

## 1. Summary

A person can sign up, verify their address, reset a forgotten password and manage their passkeys
and authenticator app, but nothing lets them change their password or their address while signed
in, or see where they are signed in. An operator can do both for them (`PATCH /api/v1/users/{id}`,
`/api/v1/users/{id}/sessions`); the person cannot.

This design adds one page on `auth.{domain}`, `/auth/account`, for the signed-in person, with
what it can change:

- **the password**: changed with the current one, or set by an account without one;
- **the address**: moved only once the new address has confirmed it, with the old address told and
  able to undo it;
- **the sessions**: where the account is signed in, each ended one by one or all but this one;
- **the second factors and passkeys**: summarised, and managed on the pages that already do it.

### Goals

- A changed address goes through verification, and nothing on the way says whether an address
  has an account.
- Every change is audited, with the person as the actor.
- Nothing here is easier from a browser left signed in than it is today from the passkey page: a
  change to how the account is protected needs a recent sign-in.
- No new way into an account: every new link is single-use, dies with what it was issued against,
  and acts only on a POST.

### Not in scope

- **Profile fields** (name, picture, locale), **deleting one's own account**, **the applications
  given consent** (withdrawing a consent) and **unlinking an external identity**: each is a
  separate, smaller issue once this page exists (§10 lists them for triage).
- **New recovery codes** from the account page: the two-factor page shows how many are left; a
  fresh set is its own issue.
- **Operators**: the Management API is unchanged but for three read-only facts on a session
  (§6.2).
- **Revoking refresh tokens** at a password change (§11, question 2).

## 2. Decisions

| Topic | Decision | Why (alternatives rejected) |
|---|---|---|
| Where the page lives | **`/auth/account`**, a hub on `auth.{domain}`, with three task pages under it: `/auth/account/password`, `/auth/account/email`, `/auth/account/sessions` | The session cookie is host-only on `auth.*`, so a page on `management.*` (the dashboard's origin) could not read it, and putting it there would mix the end-user plane with the operators' one, which the host split exists to keep apart. One task per page matches every page of the sign-in origin (one card, one form) |
| The existing pages | **Stay where they are**, linked from the hub, and gain a way back to it. `/auth/mfa/enroll` and `/auth/passkeys` keep their paths, handlers and on-the-way roles | They are reached by held requests (`?state=…`), by the step-up page and by enrolment on the way. Folding them into `/auth/account` would move every one of those entry points for no gain to the person. Rejected: a single long page with every form, which would put eight POST forms and a password field next to the sessions list |
| How it is reached | A **plain link**, `https://auth.{domain}/auth/account`, that an application puts in its own menu; the "You are signed in" page and the two existing account pages link to it. No parameter | A link with no parameter needs nothing from the application and cannot be misused. Rejected: a `return_to` parameter (a post-sign-in target never travels in a URL, security invariant), and a `client_id` for branding (§11, question 4) |
| Look and language | **The server's own look**; the language as on every page (`LanguageChoice`: the person's choice, then `Accept-Language`) | Without an authorization request there is no application whose look to wear, and an application named in the URL would let anybody dress the page as anybody |
| Who may use it | **Any active account with a real session**: `ResolveEndUser::bySession()`, never the development auto-login. Each section shows what the account's connection allows (§5.1) | A deactivated account has no session that resolves; a missing session goes to sign in and comes back |
| Accounts from another provider | **Address read-only** ("managed by {connection}"), no password section; factors, passkeys and sessions as for anybody | Social, OIDC and SAML accounts are vouched for by their provider. A local address on them would also feed `ResolveExternalAccount`'s matching (`UserRepository::matchingEmail()` over the application's pools *and the provider's own connection*), so with `CLAVIA_SOCIAL_AUTO_LINK` a new address could link another identity of that provider to this account. A pool account's address feeds the same matching, which is why it moves only to an address that confirmed it |
| Provisioned accounts (SCIM) | **Address read-only** ("managed by your organisation"); the password section as for any pool account | The directory owns the address: its next `PUT` would replace a local change. It does not manage passwords (`/ServiceProviderConfig` says so) |
| Recent sign-in | **One rule for every change to how the account signs in** (setting a password, the address, the authenticator app, passkeys) and for the sessions page: a sign-in within `CLAVIA_PASSKEY_REAUTH_WINDOW` (§11, question 1, on its name). `RecentSignIn` and its outcome `SignInAgain` move out of `Passkey\` | ASVS V3.3.4 asks for credentials again before the sessions are shown and ended. The authenticator app is today the one factor a stale browser can turn off (`BeginTotpEnrollment` and `DisableMfa` ask no recent sign-in); it joins the rule. One window, not two settings to keep apart |
| How a stale session proves itself | **It signs in again**, as on the passkey page today: `RequireSignIn` holds this page as where to come back to, and the login page offers every connection (no application). New: `RequireSignIn` takes an optional `LoginHint` (`LoginState` already carries one), so the account's address is filled in. Whoever signs in is who the page then serves (`establish()` replaces the browser's session), and nothing typed before is carried across | Every way in already exists there. Rejected: a "confirm it's you" step that keeps the session, which would need a second entry point into each first factor (password, passkey, emailed code, every provider). Rejected: carrying the form's values through the sign-in, which would hold a new password or address behind a handle for an hour |
| Concurrent changes | **Every change is made on the account as it is then**: read with `UserRepository::lockForChange()` in the transaction that saves it and dispatches its event (#461, #463, #465, #466), and checked again under the lock: still active, still at the address read, still with the password read. What is slow or outside PostgreSQL comes before or after the transaction, never inside it: verifying and hashing a password (PBKDF2), screening it, the Redis stores, ending sessions, mail. A change that moved meanwhile is `AccountChangedMeanwhile`: nothing changed, and the form again (`409`) | The rule `ResetPassword`, `ConfirmEmail` and `RemovePassword` already follow. A reset, an operator's `PATCH`, a SCIM `PUT` or a deactivation made while a password is hashed is never saved over by the copy read before it |
| Changing the password | **The current password**, typed in the form (ASVS V2.1.6); an account without one **sets** one after a recent sign-in instead | The current password is the proof a password change asks for everywhere, and it is a guess an attacker holding a session must make: it is counted by the sign-in throttle. An account without one has no current password to type, and its recent sign-in proves more than the mailbox a reset link would |
| Which sessions end | **Every other session**, with back-channel logout; this browser's session **gets a new identifier** and keeps its `sid` (ASVS V3.3.3) | Somebody changes a password because somebody else might know it. Ending this session too would sign the person out of the page they are on. Rotating its identifier ends a copy of this very cookie, which ending the others would miss. Rejected: a checkbox, one more choice to get wrong |
| The address: when it moves | **Only once the new address confirms it**: a pending change, a link to the new address, the old one kept until then | The address is how a pool account signs in and where its reset links go. Moving it at once (as `User::changeEmail()` does for an operator) would let whoever holds the session take both, and would lock a `require_verified_email` pool's account out until it verifies |
| The address: taken | **The same answer** ("we sent a link to …"); the taken address gets a notice instead of a link | No form says whether an address has an account (security invariant). Anybody with an account in an open pool could otherwise probe addresses from this page |
| The address: telling the old one | **Twice**: when a change is asked ("not you? cancel it here and change your password") and when it is done, with a link to **undo** it for `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME` (§11, question 3) | ASVS V2.2.3. Whoever holds a session can confirm from their own mailbox in seconds, so the first notice alone may arrive too late; the undo link gives the address back, verified, and ends every session |
| The undo: what it takes back | **The address and the password**: the undo form asks a pool account that has a password for a new one, set with the address in one transaction, as a reset sets one. The link does not die with the password | Whoever moved the address can send themself a reset link and choose a password before the owner reads the notice. An undo that gave back only the address would leave them a password that signs in to it. Rejected: sending the owner to the reset form afterwards, a second step during which that password still works |
| The undo: a second move | **No address change from the account page while an undo is open**: for `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME` after a confirmed change, `RequestEmailChange` answers `AddressRecentlyChanged` | The undo link answers only while the account is at the address the change made. Without this, whoever moved the address to B would move it on to C at once, and the owner's link would die with B. An operator can still change it (`PATCH`) |
| What a pending change dies with | **The current address, the password, and the session that asked**: a password change, a reset, signing out on that device or "sign out everywhere" each kills it | The owner's usual reactions to a doubt then also cancel a change they did not ask for. One pending change per account: a new request replaces it |
| Links to the old address | **Dead** once the address moves: `AccountLink::stillMatches()` already compares the address | Nothing new: a reset or verification link mailed to the old address cannot act on the account any more |
| Ending sessions | Listed on `/auth/account/sessions` (recent sign-in): **this one marked, each other ended by its `sid`, or all others at once** | ASVS V3.3.4. Ending this one is signing out, which the page offers as such |
| Applications on the sessions list | **A vetted application by its name; an unvetted one as the consent screen shows it**: the name it gave itself, marked as checked by nobody | An unvetted client's name and look never reach a sign-in page as if somebody stood behind them (`VettedClients::isVetted()`); a name chosen to read "Security check" must not look like this server's words |
| What a session shows | **When it signed in, how (`amr`), through which connection, the applications signed in through it, when it was last used, its browser and system, and its address** | What a person needs to recognise a session that is not theirs. The address and the user agent are recorded when the session is made, from the request (`AuditContext`, which already has them); "last used" is written when the idle window slides, at a minute's precision. No location lookup: no new outbound dependency |
| Second factors and passkeys | **Summarised on the hub**, managed where they are | Nothing to move; the hub says what is on and links there |
| Notices | **Mailed to a verified address only, outside the send limit, best effort**, in the page's language: password changed, address change asked, address changed | As for `secondFactorEnrolled()`: a limit anyone can exhaust would silence the one signal the owner gets; an unverified address may be a stranger's |
| Script | **None** | Every form is a POST with its CSRF token; nothing on these pages needs WebAuthn or the clipboard |

## 3. Settings

| Setting | Default | Meaning |
|---|---|---|
| `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME` | `604800` | Seconds the link mailed to the old address undoes an address change, and for which the account page refuses another change (`#[Range(86400, 2592000)]`) |

Reused as they are: `CLAVIA_PASSKEY_REAUTH_WINDOW` (the recent sign-in, §11 question 1),
`CLAVIA_VERIFICATION_LINK_LIFETIME` (the link confirming a new address, and the pending change),
`CLAVIA_ACCOUNT_EMAIL_SEND_LIMIT` (links per address, per client address, and now per account),
`CLAVIA_LOGIN_MAX_ATTEMPTS` (wrong current passwords), `CLAVIA_BREACHED_PASSWORD_CHECK`.

## 4. Model

### Domain

- **`Identity\User`** gains `passwordFingerprint(): Digest`, the digest of the password hash ("none"
  without one) that `AccountLink` computes privately today, so a pending change and a link share one
  rule. Moving the address stays `changeEmail()` then `recordEmailVerification(true)`, as a reset does.
- **`Identity\EmailChange`**, a pending change, in Redis only: its id (`EmailChangeId`, a UUID), the
  account, `from` (the address now), `to`, the `sid` of the session that asked, the password
  fingerprint, when it was asked. `EmailChange::request(User, to, sid, now, random)` refuses (`InvalidValue`)
  an address `User` would refuse and the address the account already has. `stillApplies(User, list<sid>)`:
  the account is active, at `from`, with the same password, and the `sid` is among its current sessions.
  It is asked twice at confirmation: once to refuse early, and again of the account read under its lock.
- **`Identity\AccountLink`** gains two purposes and the fields they need:
  - `ChangeEmail`, sent **to** the new address, naming the `EmailChangeId`;
  - `UndoEmailChange`, sent **to** the old address, answering while the account is at the new one.

  `AccountLink` keeps `email` as the address the link was sent to, and gains `?string $accountAddress`:
  the address the account must be at for the link to answer (null: the address it was sent to, as
  today), and `?EmailChangeId $change`. `stillMatches()` compares the account with `accountAddress ??
  email`; nothing else changes for the two purposes that exist. Neither new purpose carries a password
  fingerprint: a `ChangeEmail` link's password check is the pending change's, and an `UndoEmailChange`
  link must outlive a password whoever moved the address chose (§2).
- **`Authentication\Session`** gains `?SessionOrigin $origin` (the client address, at most 45
  characters, and the user agent, cut to 512 bytes, both as received) and `?DateTimeImmutable
  $lastUsedAt`. Both are null for a session made before them, and both are kept by `steppedUp()` and a
  rotation: it is the same session. `SessionOrigin` is a value object; nothing decides anything from it.
- **`Authentication\Event\SessionEndReason`** gains `EndedByOwner` (`ended_by_owner`: one session or all
  others, from the sessions page), `PasswordChanged` (`password_changed`) and `EmailChangeUndone`
  (`email_change_undone`). `byThePerson()` is true for the first two; an undo is recorded like a reset
  (whoever holds the old mailbox).
- **Events** (`Identity\Event`), recorded by `DirectoryTrail` with `Actor::person()`:

  | Event | Audit type | Details (never an address or a password) |
  |---|---|---|
  | `PasswordChanged` | `user.password_changed` | `set`: true when the account had none |
  | `EmailChangeRequested` | `user.email_change_requested` | `change` (the id) |
  | `EmailChangeCancelled` | `user.email_change_cancelled` | `change`, `reason` (`by_owner`, `replaced`, `mail_failed`) |
  | `EmailChanged` | `user.email_changed` | `change` |
  | `EmailChangeUndone` | `user.email_change_undone` | `change` |

  The reset's result class `Account\PasswordChanged` is renamed `NewPasswordSet`, so one name means
  one thing. The password an undo sets is the existing `PasswordReset` (`user.password_reset`): a
  password chosen from a link mailed to the account. Ended sessions are the existing `SessionsEnded`
  (`session.ended`) with the new reasons, recorded by `AuthenticationTrail`. No detail is named after
  what it holds when that would be a word the trail refuses (`password`, `token`…): hence `set`.

### Application

- **`Authentication\RecentSignIn`** and **`SignInAgain`** (moved from `Passkey\`, their callers
  following), asked by every change in §5 and by `BeginTotpEnrollment`'s and `DisableMfa`'s callers,
  which answer `SignInAgain` past the window.
- **`RequireSignIn`** takes an optional `LoginHint`, recorded on the `LoginState` it holds.
- **`Sessions`** gains:
  - `establish()` records the origin of the request (`AuditContext::clientAddress()`, `userAgent()`):
    no first factor passes anything new;
  - `resolve()` passes the instant to `SessionStore::extend()`;
  - `rotate(sessionId): ?string`: a new identifier for the same session, `sid`, clients, origin and
    expiry kept, the old identifier gone (as `stepUp()` does it: delete, save, the clients recorded
    again). Null when the browser's session is no longer current. The one way a session's identifier
    changes without a new sign-in or a step-up;
  - `endOthers(UserId, keptSid): list<Session>`: every current session of the account but one, each
    through `SessionStore::endOfUser(user, sid)` (`endBySid()`'s door). A session made while it runs is
    not among them: "everywhere else" means the sessions there were.
- **`SignOutEverywhere`** takes the reason (`one(user, sid, reason)`, `others(user, keptSid, reason)`),
  so the Management API keeps `EndedByOperator` and the account page says `EndedByOwner`. It stays the
  one door that ends an account's sessions and says so, and stays exempt in `EventsInTheirTransactionTest`
  ("ends sessions, in Redis").
- **`Account\*`** (the self-service namespace), each a use case returning its outcomes:
  - `DescribeAccount` → `AccountOverview`: the address and whether it is verified; whether the address
    may change here (and if not, who manages it); the pending change; whether the account has a
    password and since when (`passwordChangedAt()`); whether the password may change here; the
    two-factor summary (`DescribeMfa`, the passkey count); the number of current sessions. A read: no
    lock;
  - `ChangePassword` → `PasswordChangedHere | CurrentPasswordRejected | PasswordRejected | SignInAgain |
    AccountChangedMeanwhile | PasswordNotManagedHere`;
  - `RequestEmailChange` → `EmailChangePending | AddressUnchanged | InvalidAddress | SendLimitReached |
    AddressRecentlyChanged | MailNotSent | SignInAgain | AddressNotManagedHere`; `CancelEmailChange`;
  - `ConfirmEmailChange` → `EmailMoved | AccountLinkRefused`; `UndoEmailChange` → `EmailMovedBack |
    PasswordRejected | AccountLinkRefused`;
  - `ResendVerification` (the hub's "send me a link" for an unverified address), through
    `SendAccountLink::verification()`;
  - `OwnSessions`: `of(EndUser)` (the person's sessions as `OwnSession`: the session, the applications
    still registered among its clients, each vetted or not, whether it is this one), `end(EndUser, sid)`,
    `endOthers(EndUser)`, each after `RecentSignIn`, ending through `SignOutEverywhere`.

  **Events and transactions** (#463, `EventsInTheirTransactionTest`): `ChangePassword`,
  `ConfirmEmailChange` and `UndoEmailChange` change the account, so each holds a `TransactionManager`
  and saves and dispatches in one `transactional()`, the account read with `lockForChange()` there;
  their `SessionsEnded` goes through `SignOutEverywhere` after the commit. `RequestEmailChange` and
  `CancelEmailChange` change only a pending change, in Redis, which no transaction covers: they join the
  test's exemptions with that reason, as `SignOutEverywhere` did. `OwnSessions` dispatches nothing itself.
- **`Port\EmailChangeStore`** (Redis, `email-change:<user id>`): `put(EmailChange, ttl): ?EmailChange`
  (replacing any, and returning the one it replaced in the same command, `SET … GET`, so a replacement
  is recorded once however many requests race), `of(UserId)`, `claim(UserId, EmailChangeId): bool` (a
  conditional delete: only if it is still that one, and true for the one caller that removed it);
  `recordMove(UserId, ttl)`, `movedRecently(UserId): bool` and `forgetMove(UserId)`
  (`email-moved:<user id>`, kept for `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME`: §2, a second move). Its double
  `InMemoryEmailChangeStore` and `EmailChangeStoreContract`.
- **`Port\SessionStore`** changes: a session is saved with its origin; `extend(sessionId, ttl,
  DateTimeImmutable $usedAt)` writes when it was last used, beside the session and with its lifetime
  (`session-used:<digest>`, one `SETEX` in the same `MULTI`, skipped when the stored instant is less
  than a minute old). `SessionStoreContract` gains both; nothing else in the port changes: there is
  already `ofUser()` to list an account's sessions and `endOfUser()` to end one.
- **`AccountMail`** gains `passwordChanged`, `emailChangeLink`, `emailChangeTaken`, `emailChangeRequested`
  and `emailChanged` (with the undo link); `SendAccountLink` sends them (§5.6). The link and the taken
  notice are counted once by `RequestEmailChange` before either is chosen, so `SendAccountLink` gains a
  way to send them without counting again (today `send()` and `addressTaken()` each call `allowOne()`).
- **Nothing here removes a way in**: no passkey, factor or password is taken away, so the last-way-in
  and per-account counts that #467 holds under the account's lock are not touched.

### Migrations

None. A pending change and its links live in Redis like every other link; a session's origin and
last use live with the session.

## 5. Flows

Every POST below carries the CSRF token; one without it goes back to the page it came from,
changing nothing. Every page needs a session that `ResolveEndUser::bySession()` resolves, or the
person signs in first and comes back (`RequireSignIn`), except the two pages an emailed link opens.

### 5.1 The hub

`GET /auth/account` (`DescribeAccount`), for the account of the session, shows in this order:

1. **Address**: the address, *Verified* or *Not verified*. Then, by the account's connection:
   - a pool or `email`, not provisioned, with mail available: **Change** (§5.3), and while a change is
     pending, "Waiting for confirmation from {to}" with **Cancel**; within the undo lifetime of a
     confirmed change, "Changed recently" instead of **Change** (§2, a second move);
   - a pool account a directory provisioned (`ProvisionedAccountRepository::find()`): "Managed by your
     organisation";
   - social, OIDC or SAML: "Managed by {connection's display name}";
   - unverified, in a pool, with mail available: **Send a verification link** (`ResendVerification`,
     within the send limit; the answer says it was sent, or to try later).
2. **Password**, for a pool account only: "Last changed {date}" (or "Not set"; nothing when
   `password_changed_at` is unknown), **Change** or **Set a password** (§5.2).
3. **Two-step verification**: the authenticator app on or off, the passkeys, the recovery codes left;
   **Manage** goes to `/auth/mfa/enroll`, and **Passkeys** to `/auth/passkeys` when passkeys are on.
4. **Where you're signed in**: how many sessions; **Manage** goes to `/auth/account/sessions`.
5. **Sign out**.

Viewing the hub needs no recent sign-in: it shows what the existing pages already show to the session.

### 5.2 Changing the password

`GET /auth/account/password` shows, for an account with a password, the current password
(`autocomplete="current-password"`) and the new one (`new-password`) with the policy's hint (and the
breached-password hint while the check is on); without one, the new password only. For an account
outside a pool, the page and its POST answer a `303` to the hub.

`POST /auth/account/password` runs `ChangePassword`:

1. The account (read without a lock) is in a pool, or `PasswordNotManagedHere` (the hub).
2. **With a password**: the sign-in throttle for the account's address and the client address
   (`LoginThrottle::isThrottled()`), then the current password verified (`PasswordHasher`, PBKDF2, no
   lock held). Throttled or wrong is one outcome, `CurrentPasswordRejected`, one message, the form again
   (`400`): the failure is counted (`recordFailure()`) and recorded as a failed authentication
   (`SignInRefused`, method `pwd`, `wrong_password` or `throttled`), dispatched outside any transaction
   so nothing rolls it back. **Without one**: a recent sign-in, or `SignInAgain` (the login page, back
   here, the new password typed again).
3. The new password through `PasswordScreen` (the policy, then breached passwords, an outbound call);
   refused is `PasswordRejected` with the reason, the form again (`400`), nothing changed. Then hashed
   (PBKDF2), still outside any transaction.
4. In one transaction: the account read again with `lockForChange()` and checked: still active, and its
   password still the one step 2 verified (the hash read in step 1; for an account that had none, still
   none). Anything else (a reset, an operator's `PATCH`, a deactivation, a rehash by a sign-in, a
   password set by another tab) is `AccountChangedMeanwhile`, nothing changed, the form again (`409`,
   "Your account changed meanwhile. Try again."). Otherwise `User::changePassword()`
   (`password_changed_at` moves), saved, `PasswordChanged` dispatched, all in that transaction.
5. After the commit: `SignOutEverywhere::others()` with `PasswordChanged`, so back-channel logout tells
   every application signed in through another session; `Sessions::rotate()` for this one, its new
   cookie set with the answer. When this session ended meanwhile (an owner's "sign out everywhere" on
   another device), `rotate()` answers null: the password stays changed (whoever changed it knew the
   current one, or had just signed in), and the answer is the login page.
6. The notice "your password was changed" to the address, when verified (§5.6), after the commit.
7. The hub, with "Password changed. You were signed out everywhere else."

What dies with the old password, with nothing to do: reset links (their fingerprint, checked again
under the lock by `ResetPassword`), and a pending address change (§5.3, its fingerprint, checked again
under the lock by `ConfirmEmailChange`).

A password sign-in that verified the old password just before step 4 commits and establishes its
session just after step 5 ran keeps that session: the same window a reset has today. It is narrow (the
sign-in must have known the old password), and closing it would need sessions to remember the password
they were made with; §11 question 2 is where a stronger answer belongs.

### 5.3 Changing the address

`GET /auth/account/email` shows the address now and one field for the new one; it is the hub for an
account whose address is not managed here, or when no mail can be sent.

`POST /auth/account/email` runs `RequestEmailChange`:

1. The address is managed here (a pool or `email`, not provisioned, and `Mailer::canSend()`), or
   `AddressNotManagedHere`.
2. A recent sign-in, or `SignInAgain` (back to this page, the address typed again).
3. No confirmed change within `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME` (`EmailChangeStore::movedRecently()`),
   or `AddressRecentlyChanged`, "Your address changed recently; it can change again later" (`409`, §2).
4. `EmailChange::request()`: an address that cannot be one is `InvalidAddress`; the address the account
   has is `AddressUnchanged`. Both are about what the person typed, and say so (`400`).
5. The send limit, once, against the new address, the client address and the account (an
   `AttemptCounter` namespace of the account limit, `email-change:`): past any, `SendLimitReached`, "try
   again later" (`429`), before anything is stored or sent, whether the address is free or taken. The
   limit per account bounds the mail an open pool's account could send to strangers, and the notices to
   the old address (step 8), which are outside the limit.
6. The new change is stored (`CLAVIA_VERIFICATION_LINK_LIFETIME`), replacing any (`put()`); then
   `EmailChangeCancelled` (`replaced`) when one was replaced, and `EmailChangeRequested`. The replaced
   change's link dies with it, since a link answers only for the change the store holds.
7. Then, by whether the new address is taken in the account's connection
   (`UserRepository::findByEmail()`):
   - **free**: a `ChangeEmail` link mailed to it;
   - **taken**: the notice "someone asked to move an account to this address, which already has one"
     mailed to it instead.

   The page answers the same either way: "We sent a link to {to}. The change takes effect when you
   open it." The hub shows the pending change either way, so its absence says nothing. **A mail that
   cannot be sent** is `MailNotSent` either way, the same `503` page "We could not send the email. Try
   again later.": a link is closed again (as `SendAccountLink` does today), the pending change claimed
   back (`claim()`) and `EmailChangeCancelled` recorded (`mail_failed`). A failure that said "taken" and
   not "free", or the reverse, would tell the asker what step 7 hides.
8. The notice "a change of your address to {to} was asked" to the old address when verified (§5.6),
   with "Not you? Sign in, cancel the change and change your password." Best effort.

`POST /auth/account/email/cancel` (`CancelEmailChange`): the pending change the hub showed claimed
(`claim()`, by its id, a hidden field, so a cancel never removes a newer change it did not show),
`EmailChangeCancelled` (`by_owner`) when it was still there, the hub either way. No recent sign-in:
cancelling only takes something away.

**Confirming** (`ConfirmEmailChange`):

- `GET /auth/account/email/confirm?token=…` shows "Use {to} as your account's address?" and
  **Confirm**. It does not print `from`: whoever holds the new mailbox may not be the account's owner
  (a mistyped address), and learns nothing of the account from the page. Nothing is spent: a mail
  scanner's GET changes nothing. The page needs no session: the link may be opened on any device.
- `POST /auth/account/email/confirm`, in order:
  1. the link claimed (`GETDEL`), its purpose `ChangeEmail`, and the account found;
  2. the pending change claimed (`EmailChangeStore::claim()` with the id the link names): a replaced or
     cancelled change, or a second POST of the same link, stops here;
  3. `EmailChange::stillApplies()` with the account and its current sessions (`Sessions::of()`), and the
     address still managed here (the connection's kind, no `ProvisionedAccount`); then the move's marker
     set (`recordMove()`, §2), before the commit so that no request slips between the commit and the
     marker, and forgotten again if step 4 refuses;
  4. one transaction: the account read again with `lockForChange()`, step 3 asked again of it (a reset,
     an operator's change, a SCIM `PUT` or a deactivation committed meanwhile is seen here), the address
     moved and marked verified (the link proved the mailbox), saved, `EmailChanged` dispatched. A
     unique-constraint refusal (the address taken since it was asked, by a sign-up or another account's
     confirmation) rolls it back;
  5. after the commit: the notice "your address was changed to {to}" to the old address, when it was
     verified, with an `UndoEmailChange` link (`CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME`) (§5.6).

  Any refusal in steps 1 to 4 is one `AccountLinkRefused`, the page "This link can no longer be used",
  and spends what was claimed: the link and the change are single-use whatever the outcome. The person
  holding the new mailbox may learn from a refusal at step 4 that the address has an account since,
  which they could learn by signing in.
- The page says it is done and offers **Sign in** (or the hub, when this browser is signed in to the
  account). Confirming signs nobody in.

Sessions are kept: the change was asked by a session that signed in recently, and the owner's other
sessions are what lets them change it back.

Links issued to the old address (verification, reset) die with it: `stillMatches()` compares the
address. A `require_verified_email` pool's account never meets an unverified address on the way, since
its address only ever moves to a confirmed one.

### 5.4 Undoing an address change

- `GET /auth/account/email/undo?token=…` shows "Give your account back the address {from}?" and
  **Undo**, nothing spent; for a pool account with a password, the form asks for a new one too
  (`new-password`, the policy's hint): whoever moved the address may have chosen the one it has.
- `POST /auth/account/email/undo` (`UndoEmailChange`), in order:
  1. the link looked up (not spent) and its purpose `UndoEmailChange`, then the new password, when the
     form asks for one, screened and hashed (`PasswordScreen`, PBKDF2): refused is `PasswordRejected`,
     the form again, the link kept for another try, as `ResetPassword` does;
  2. the link claimed (`GETDEL`), the account found, `stillMatches()` (active, still at the address the
     change made; the password is not compared: §2);
  3. one transaction: the account read again with `lockForChange()`, `stillMatches()` asked again of it,
     the address moved back to `from` and marked verified (it was, or no undo link would exist), the new
     password set when one was asked, saved; `EmailChangeUndone` and, with a password, `PasswordReset`
     dispatched. A unique-constraint refusal (the old address taken since) rolls it back;
  4. after the commit: every session ends (`SignOutEverywhere`, `SessionsEnded(EmailChangeUndone, …)`,
     with back-channel logout), a pending change is removed (`of()` then `claim()`; it dies with `from` in
     any case), and the
     move's marker forgotten (`forgetMove()`), so the owner may change the address again.

  Any refusal in steps 2 and 3 is `AccountLinkRefused`.
- The page says the address is back, that every session was signed out, and asks the person to sign in
  and check their passkeys and two-step verification: a factor whoever moved the address added while
  they held a recent session stays (§7). It offers **Sign in**.

### 5.5 Sessions

`GET /auth/account/sessions` (`OwnSessions::of()`) needs a recent sign-in, or the person signs in
again first (ASVS V3.3.4): the list names devices and addresses. Each current session of the account,
this one first then the most recently used:

- "This device" on the current one, whose button is **Sign out** (`POST /auth/logout`, as today);
- the browser and system, summarised from the user agent by the page (`UserAgentSummary`, a small
  table of the common browsers and systems; anything else is "Unknown browser"), and the address;
  "Unknown device" for a session made before origins were kept;
- signed in {date}, how ("Password and authenticator app", "Passkey", "Code sent by email", "Google"…,
  worded from `amr` and the connection's display name), last used {relative time};
- the applications signed in through it: a vetted one by its name, an unvetted one by the name it gave
  itself and "not checked by anyone" (§2), as the consent screen words it;
- **End** on every other: `POST /auth/account/sessions/{sid}/end` (`OwnSessions::end()`): the
  account's session by that `sid` ended (`SessionsEnded(EndedByOwner)`, back-channel logout); one that
  is gone already, or another account's `sid`, is the list again with "That session had already
  ended" (`404`). Ending this session by its `sid` is refused (`409`): sign out says what it does.
- **Sign out everywhere else**: `POST /auth/account/sessions/end-others` (`OwnSessions::endOthers()`).

A POST from this page whose own session has ended meanwhile (signed out on another device, ended by an
operator, the account deactivated) ends nothing: the session check comes first, and the browser goes to
sign in and back to the list. The CSRF token is the browser's, not the session's, so it is not what
refuses it.

### 5.6 Mail

Each in the page's language (`AuthPageResponder::language()`), through `AccountMail`, plain text, the
deployment's sender:

| Mail | To | When | Limit |
|---|---|---|---|
| `mail.email_change` (the link) | the new address | §5.3, step 7, the address free | the send limit (step 5) |
| `mail.email_change_taken` | the new address | §5.3, step 7, the address taken | the send limit (step 5) |
| `mail.email_change_requested` | the old address, verified | §5.3, step 8 | outside, best effort; bounded by step 5's limit per account |
| `mail.email_changed` (the undo link) | the old address, verified | §5.3, confirming, step 5 | outside, best effort |
| `mail.password_changed` | the address, verified | §5.2, step 6 | outside, best effort |

Every mail is sent once what it reports is committed (or, for a pending change, stored), never inside a
transaction or under a lock.

- **A notice that cannot be sent** leaves the change standing: the trail has it, and the failure is
  logged (`CountingMailer` counts it).
- **The link to the new address, or the notice that it is taken**, is what the change waits for: either
  failing is the same `503` and takes the pending change back (§5.3, step 7), so nothing waits on a mail
  that never left.
- **The undo link** rides on a notice: when it cannot be sent, the change stands and no undo exists. The
  link is closed again, so no undo token is left in the store that nobody received; the owner's remedy is
  then an operator's. The confirmation does not fail for it: the person confirming proved the new
  mailbox, and refusing them because the old one cannot be written to would make the change depend on a
  mail server they do not run.
- **With the `none` mail backend** (`Mailer::canSend()` false) the address cannot change here at all
  (§5.3, step 1), and the hub says so; the password can, without its notice.

### 5.7 Races and edge cases

| Case | What happens |
|---|---|
| Two changes asked at once, or one after another | One pending change per account: `put()` replaces, and returns what it replaced in the same command, so `replaced` is recorded once. The older link names a change the store no longer holds, and `claim()` refuses it. Two tabs each think theirs is pending; the hub shows the one that is |
| Two accounts asking for the same new address | Both are free when asked, both links are sent; the first confirmation wins, the second meets the unique constraint at step 4 and is `AccountLinkRefused` |
| A reset racing a confirmation | Both lock the account. A reset first changes the password and ends every session: the confirmation's `stillApplies()` under the lock fails (fingerprint, and the asking `sid` is gone). A confirmation first moves the address: `ResetPassword`'s `stillMatches()` under the lock fails (address) |
| A reset racing a password change | `ChangePassword` sees, under the lock, a password that is not the one it verified: `AccountChangedMeanwhile`. The reset ended every session, this one too |
| An operator's `PATCH` or a SCIM `PUT` meanwhile | Seen under the lock as a moved address or password: a confirmation, an undo or a password change is refused, the operator's or directory's change kept. An account a directory provisions after a change was asked is refused at step 3 of the confirmation |
| A deactivated account | No session resolves, so no page of the hub opens and no POST acts. A link (confirm, undo) fails `stillMatches()` or `stillApplies()`, asked again under the lock. A deactivation committed during a password change is seen under the lock |
| An external or provisioned account | Its address is never changed here (§2); `RequestEmailChange` refuses it (`AddressNotManagedHere`), and the confirmation checks again |
| The asking session ends | A pending change dies with it (`stillApplies()`). A page left open posts into nothing: the session check comes first, and the browser goes to sign in and back to the page, nothing changed |
| A sign-in replaces the session behind an open page | Its POST acts for whoever the new session is, after that page's own checks: the CSRF token is per browser, and every POST resolves the account from the session, never from the form |

### 5.8 The other pages

- The "You are signed in" page (`LoginPages::signedIn()`) gains **Manage your account**.
- `/auth/mfa/enroll` and `/auth/passkeys` gain a link back to the hub when they are not on the way to
  an application.
- **The authenticator app** (`POST /auth/mfa/enroll`, `…/confirm`, `/auth/mfa/disable`) needs a recent
  sign-in, as passkeys do, except on the way to an application (`mfa-policies.md` §5.3), where the
  held request already decided who may enrol. Past the window, the person signs in again and comes
  back to the settings.

## 6. Interfaces

### 6.1 Pages

| Route | Methods | Handler | Session | Recent sign-in |
|---|---|---|---|---|
| `/auth/account` | GET | `AccountHandler` | yes | no |
| `/auth/account/verify-email` | POST | `AccountHandler` | yes | no |
| `/auth/account/password` | GET, POST | `AccountPasswordHandler` | yes | to set one (§5.2) |
| `/auth/account/email` | GET, POST | `AccountEmailHandler` | yes | to ask (§5.3) |
| `/auth/account/email/cancel` | POST | `AccountEmailHandler` | yes | no |
| `/auth/account/email/confirm` | GET, POST | `EmailChangeLinkHandler` | no | no |
| `/auth/account/email/undo` | GET, POST | `EmailChangeLinkHandler` | no | no |
| `/auth/account/sessions` | GET | `AccountSessionsHandler` | yes | yes |
| `/auth/account/sessions/{sid}/end`, `…/end-others` | POST | `AccountSessionsHandler` | yes | yes |

Page classes in `AccountSettingsPages` (`AccountPages` is sign-up's and reset's). Templates
`auth/account`, `auth/account-password`, `auth/account-email`, `auth/account-email-link` (confirm and
undo), `auth/account-sessions`, on the existing look: one `card card-wide`, the sections of the
two-factor page (`factor`, `factor-head`, the `status-on`/`status-off` pills), `partial::field`,
`partial::notice` (`kind: info` for "Waiting for confirmation"), `partial::csrf`, and `danger-outline`
for **End** and **Sign out everywhere else**. No page loads a module, so each carries the policy of a
page without script; `form-action` is `'self'`, none being tied to an authorization request. Words in
`translations/en.arb` and `fr.arb` (`account.*`, `mail.email_change*`, `mail.password_changed`), checked
by `CatalogueTest`; every page and variable an `AuthPagesEscapingTest` case, the user agent, the
connection's display name and an unvetted application's name among the hostile values.

### 6.2 Management API

- `UserSession` (`GET /api/v1/users/{id}/sessions`) gains `client_address`, `user_agent` and
  `last_used_at`, each nullable (a session from before them), named as on an audit event. Read only;
  the examples gain them.
- The audit event types gain the five of §4; `session.ended`'s `reason` gains `ended_by_owner`,
  `password_changed` and `email_change_undone`. Webhook filters accept them like any type.
- Nothing is written: an operator still changes a password or an address through `PATCH`.

### 6.3 Elsewhere

- **The authorization server's document** and **discovery**: unchanged. The page is under `/auth`,
  which neither describes; no standard metadata names an account page.
- **Guides**: `getting-a-token.md` says an application may link its users to
  `https://auth.{domain}/auth/account`.
- **Dashboard** (clavia-dashboard, its own issue): the three session fields on a user's sessions, and
  the new audit event types in the trail's filter.
- **SDKs**: nothing; the URL is the issuer's host and a fixed path.

## 7. Security rules

- **A stale browser changes nothing about how the account signs in.** Setting a password, moving the
  address, the authenticator app, passkeys and the sessions page need a sign-in within the window;
  changing a password needs the current one, counted as a sign-in attempt.
- **The address moves only to an address that confirmed it**, by a POST from the page its link opens
  on. Nothing on the way says whether the address has an account: the same page, the same pending
  change on the hub, the same mail count; the taken address learns it, which its owner could learn by
  signing in.
- **A pending change dies with any of the owner's reactions**: a new password, a reset, signing out
  the session that asked, signing out everywhere, cancelling. It also dies if the address it moves from
  changes first.
- **The old address can take its account back** for a week: a link it alone received, acting on a
  POST, which also sets a new password and ends every session, so whoever moved it is signed out and
  holds no password that works. The address cannot be moved on again from the account page meanwhile,
  so the link cannot be outrun. What it cannot take back: a passkey or an authenticator app whoever
  moved the address added while they held a recent session, and the refresh tokens applications hold
  (§11, question 2). The undo's page sends the owner to check their factors, and an operator's reset
  removes them.
- **Every change is made on the account as it is then**: read with `lockForChange()` in the transaction
  that saves it and dispatches its event, every condition checked again there; PBKDF2, the
  breached-password service, Redis and mail never run under the lock. A change that lost a race changes
  nothing and says so.
- **A password change signs out everybody else**, every application through back-channel logout,
  and gives this browser a new cookie.
- **No link outlives what it was issued for**: `ChangeEmail` names one pending change; `UndoEmailChange`
  answers only while the account is at the address the change made; reset and verification links die
  with the old address. Every link is single-use, stored as its digest, and spent only by a POST.
- **An account's address is changed here only where Clavia owns it**: a pool or `email`, never an
  external connection (whose matching would follow it) or a directory's account (which would overwrite
  it).
- **A session's origin informs, it never decides**: the address and the user agent are shown to the
  account's owner after a recent sign-in, and to operators; nothing grants or refuses anything by them.
- **The pages run no script**, carry the CSRF token on every POST, print every value escaped, and
  read no target from the URL: every redirect is a fixed path of this server. No page is tied to an
  authorization request, so every page's `form-action` is `'self'`. The user agent, a connection's
  display name and an unvetted application's name are printed as text, never trusted as markup, and an
  unvetted name is marked as such.
- **The trail names the person**, never an email address or a password: the fields are the facts in §4
  (the request's client address and user agent are on every event already, as today).

## 8. Tests

- **Unit**: `EmailChange` (request, `stillApplies()` over each of its conditions); `AccountLink` with
  the two purposes and `accountAddress`; `User::passwordFingerprint()`; `SessionOrigin`'s bounds;
  `SessionEndReason::byThePerson()`; each use case of §4 with doubles, every outcome; `UserAgentSummary`
  on a table of real user agents and nonsense.
- **Contracts**: `SessionStoreContract` (an origin kept, `last_used_at` written by `extend()` and
  read by `ofUser()`, a session saved before them reading back null), `EmailChangeStoreContract` (one
  per account, `put()` returning what it replaced, `claim()` true once and only for the change it names,
  the move's marker set, read and forgotten), each run by the double and the Redis adapter.
- **Races** (integration or acceptance, interleaving two requests as #451 and #464 did): a password
  change and a reset; a confirmation and a reset; a confirmation and an operator's `PATCH`; two
  confirmations for the same new address from two accounts; a password change and a deactivation. In
  each, the one that commits second sees the first under the lock and changes nothing.
- **Architecture**: `EventsInTheirTransactionTest` passes with `RequestEmailChange` and
  `CancelEmailChange` listed, and with `ChangePassword`, `ConfirmEmailChange` and `UndoEmailChange` not.
- **Acceptance**:
  - `AccountPageTest`: the hub for a pool, `email`, social, SAML and provisioned account, each showing
    what §5.1 says; signed out goes to sign in and back; the development auto-login is refused;
  - `ChangePasswordTest`: changed with the current password, other sessions ended and the back-channel
    logout sent, this cookie rotated and the old one dead, the notice mailed; a wrong current password
    refused and counted, the throttle reached; a breached or short password refused with nothing
    changed; set by an account without one only after a recent sign-in; an old reset link dead;
    `user.password_changed` and `session.ended` (`password_changed`) by the person;
  - `ChangeEmailTest`: asked, mailed, confirmed on the POST only (a GET spends nothing, and its page
    does not print the old address), the address moved and verified, sign-in with the new address works
    and with the old one is rejected, the old address mailed and its links dead; a taken address answered
    the same, counted the same, and mailed a notice; a mail failure the same `503` whether free or taken,
    the pending change gone; refused once the asking session ended, the password changed, a newer change
    asked, or it was cancelled; the send limit per account; a second change refused within the undo
    lifetime; external and provisioned accounts refused; each event in the trail;
  - `UndoEmailChangeTest`: the address back and verified, the new password set (a refused one keeps the
    link), every session ended, the link single-use, alive after the password changed and dead once an
    operator moved the address again; a new change possible after it;
  - `AccountSessionsTest`: the list after a recent sign-in only, this session marked, the user agent
    and address shown, an unvetted application marked, one ended (back-channel logout, `ended_by_owner`),
    another account's `sid` `404`, all others ended and this one kept, a POST from a page whose session
    ended meanwhile ending nothing;
  - `MfaSettingsTest`: the authenticator app's enrolment and switch-off ask for a recent sign-in, but
    not on the way;
  - the Management API's sessions answer with the new fields, against the contract.
- **End to end** (`test/e2e/features/account.feature`): a person changes their address through the
  mail in Mailpit and signs in with it; changes their password and the other browser is signed out.
- **Pages, catalogue and trail**: `AuthPagesEscapingTest`, `CatalogueTest`, `AuditTrailsTest`,
  `OpenApiExamplesTest`, `ManagementGuidesTest`.

## 9. Slices

Each slice adds its own section's actions to the hub; until then the hub shows the facts read-only, and
links to nothing that does not exist.

1. **The hub and the shared recent sign-in.** `RecentSignIn` and `SignInAgain` moved and applied to the
   authenticator app; `RequireSignIn` with a `LoginHint`; `DescribeAccount` and `/auth/account` with the
   address (read-only, with who manages it), the password's date, the two-step summary and the sessions
   count; `ResendVerification`; the links from the "signed in" page and back from the two existing
   pages. *Done when* a signed-in person of every kind of connection sees what §5.1 says (no action
   yet but the verification link), a stale session cannot enrol or turn off the authenticator app, and
   the pages pass the escaping and catalogue tests in English and French.
2. **Where a session came from.** `SessionOrigin` and `last_used_at` on `Session`, `Sessions` and
   `SessionStore` (port, Redis, double, contract), kept by a step-up; the three fields on the Management
   API's `UserSession` and its examples. *Done when* every new session records its client address and
   user agent, its last use moves at most once a minute, a session made before reads back null, and the
   Management API answers the three fields against its contract.
3. **The sessions page.** `Sessions::endOthers()`; `SignOutEverywhere` taking the reason; the
   `ended_by_owner` reason; `OwnSessions`; `UserAgentSummary`; `/auth/account/sessions` and the hub's
   **Manage**. *Done when* a person who signed in recently sees each of their sessions with its device,
   address, last use and applications (an unvetted one marked), ends one or all the others, and each
   application signed in through them is told.
4. **Changing the password.** `ChangePassword` (locked and re-checked, §5.2), `Sessions::rotate()`, the
   `PasswordChanged` event and reason, `NewPasswordSet`, the notice, the page. *Done when* a person
   changes their password with the current one (or sets one after a recent sign-in), every other session
   ends with back-channel logout, this one gets a new cookie, a wrong current password is throttled like a
   sign-in, a reset racing it wins cleanly, and the trail has it.
5. **Changing the address.** `EmailChange`, `EmailChangeStore` (Redis, double, contract), the two
   `AccountLink` fields and the `ChangeEmail` purpose, `RequestEmailChange`, `CancelEmailChange`,
   `ConfirmEmailChange`, the three mails, the pages, the end-to-end scenario. *Done when* an address
   moves only once the new address confirms it on a POST, a taken address gets the same answer, count
   and failure as a free one, the old address is told, every condition of §5.3 and §5.7 under which a
   pending change dies is covered, and the races of §8 hold.
6. **Undoing an address change.** `UndoEmailChange` (with the new password), the purpose,
   `CLAVIA_EMAIL_CHANGE_UNDO_LIFETIME`, the move's marker and the refusal of a second change, the link in
   the "address changed" mail, the page. *Done when* the old address gives the account its address back
   within the lifetime with a password of its choosing, every session ends, the address cannot be moved
   on from the account page meanwhile, and the link dies once used or once an operator moves the
   address.
7. **Dashboard** (clavia-dashboard, after slice 2 for the fields and slices 4 to 6 for the event types):
   the session fields and the new audit event types. *Done when* an operator sees a user's sessions'
   device, address and last use, and filters the trail by the new types.

The order is buildable as listed: 3 shows what 2 records, and 4 ends sessions through 3's
`endOthers()`. 5 needs only slice 1 (and may go before 2 to 4); 6 needs 5.

Each slice updates `CLAUDE.md` (the account page under Sign-in; `Sessions`' new doors; the trail's
events), the changelog, and, for 2, the Management API document; the first sets this document to
**agreed**.

## 10. For triage after this design

Issues this page makes small, not part of it: profile fields (name, locale) on the hub; deleting
one's own account; the applications holding a consent, with **Withdraw** (`WithdrawConsent` exists for
operators); unlinking an external identity; a fresh set of recovery codes; a notice for every factor
added from the account pages (today a passkey or an authenticator app is mailed about only when made on
the way to an application, so a factor added by whoever holds a recent session goes unannounced, §7).

## 11. Open questions

1. **The window's name.** Every change here uses `CLAVIA_PASSKEY_REAUTH_WINDOW`, which then names
   one use of many. *Recommendation:* rename it `CLAVIA_REAUTH_WINDOW` in slice 1, reading the old
   name until 1.0 with a `Settings::warnings()` entry, so a deployment that set it keeps its value.
   *Consequences:* `Settings` reads no alias today (its parameters *are* the variables), so slice 1 adds
   the one fallback in `Bootstrap\EnvironmentVariables` or `Settings::fromEnvironment()`, with a test;
   the deploy kits, `docs/PRODUCTION.md` and the changelog name the new variable. Keeping the old name
   costs nothing now and a misleading name for good; a second, separate window is the rejected third
   way (§2).
2. **Refresh tokens at a password change, and at an undo.** A change ends sessions, and back-channel
   logout tells applications, but refresh tokens the applications hold stay good, as after a reset today.
   *Recommendation:* not in this design. Whether a password change, a reset or an undo also revokes the
   account's refresh families is one decision for all three, with its own issue.
   *Consequences:* a password change made because a device was stolen leaves that device's applications
   signed in until they act on back-channel logout or their refresh token expires; an undo (§5.4) leaves
   whoever moved the address the refresh tokens they obtained meanwhile. Revoking them signs the person
   out of every installed application, which a change made for hygiene may not want, so the issue should
   weigh revoking at an undo and a reset (a suspected takeover) apart from a plain change.
3. **The undo link** (§5.4, slice 6). It is the one remedy when whoever holds a session confirms from
   their own mailbox before the owner reads the first notice. *Recommendation:* build it, a week by
   default, with the new password and the refusal of a second move (§2).
   *Consequences:* a purpose, a page, a setting and a marker in Redis; the owner cannot change the
   address again from the account page for a week after a change (an operator still can); the undo asks
   a pool account for a new password. Without it, slice 6 goes, the first notice ("a change was asked")
   is the owner's only warning, and a takeover through a recent session is an operator's to repair.
4. **An application's look and a way back.** An application could link with its `client_id` so the
   page wears its look and offers "Back to {application}". *Recommendation:* not now. If it is wanted:
   a vetted first-party client's look only (never an unvetted one's, as on the sign-in pages), and the
   way back to its `initiate_login_uri`, which only an operator registers; never a URL from the request.
   *Consequences:* the pages wear the server's look, and a person returns to the application with the
   browser's back button or its own menu. Adding it later changes only the hub's handler and its
   `form-action` (the `initiate_login_uri`'s origin), not the flows.
5. **A switch to forbid address changes**, per pool, for deployments whose addresses are fixed
   elsewhere. *Recommendation:* not now: external and provisioned accounts are already read-only,
   which covers the directories; a pool is self-service by nature, and the switch can be added as
   `allow_email_change` on the connection without touching anything here.
   *Consequences:* a deployment whose pool addresses are issued by an employer but not provisioned by
   SCIM lets people move them to private addresses, and only an operator moves them back. The switch,
   when it comes, is a connection column (a migration), the Management API field, and one more case of
   `AddressNotManagedHere`.
