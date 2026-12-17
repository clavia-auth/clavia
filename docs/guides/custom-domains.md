# Custom domains

A tenant's sign-in pages and endpoints are served at `auth.{slug}.example.com` (the system tenant's at
`auth.example.com`). A tenant can serve them on a domain of its own as well, such as `login.acme.example`, once DNS
proves the tenant controls that domain. This guide is for whoever sets one up.

Custom domains are managed with your tenant's Management API, by a token carrying `read:custom_domains`,
`create:custom_domains` or `delete:custom_domains`. After the upgrade that brings them, run
`$CLAVIA management-api:register` once in each tenant (with `--tenant`), then grant the scopes to whoever needs them,
as for any scope (see [Scopes and roles](scopes-and-roles.md)).

The deployment must allow them: `CLAVIA_CUSTOM_DOMAINS` is off by default, and every operation that would add or
prove a domain answers `409` until it is on. Its operator also names `CLAVIA_CUSTOM_DOMAIN_TARGET`, the host your
domain points at.

## Adding a domain

```http
POST /api/v1/custom-domains HTTP/1.1
Host: management.acme.example.com
Authorization: Bearer eyJ…
Content-Type: application/json

{"domain": "login.acme.example"}
```

The answer (`201`) is the domain, `pending`. It serves nothing yet, and it names two records to publish in the
domain's zone:

- the **proof**, `verification`: a `TXT` record named `_clavia-challenge.login.acme.example`, holding the value
  given (`clavia-domain-verification=…`). DNS publishes it, so it is no secret, and the zone may hold other values
  under the same name;
- the **route**, `cname_target`: a `CNAME` from `login.acme.example` to that host, so browsers reach this server.

A name is refused (`422`, at `/domain`) when it is no host name, or when it is the deployment's own domain or a host
under it, where only Clavia's own hosts are. It is refused (`409`) when your tenant has it already, when another
tenant's domain of that name serves, or when your tenant holds twenty domains. Adding a name holds nothing: another
tenant may add it too, and the first to prove it is the one served.

## Proving it

Once the `TXT` record is published, ask for it to be looked for:

```http
POST /api/v1/custom-domains/{custom_domain_id}/verify HTTP/1.1
Host: management.acme.example.com
Authorization: Bearer eyJ…
```

Found holding the challenge, the domain is `verified` (`200`), and from then on serves your tenant: its sign-in
pages, its endpoints, its discovery document at `https://login.acme.example/.well-known/openid-configuration`.
Not found, nothing changes and the answer is `409`: DNS takes time to spread, so ask again once the record is
visible. The deployment's edge gets the domain's certificate at the first visit, once Clavia confirms the domain
is verified.

`GET /api/v1/custom-domains` lists your tenant's domains, and `GET /api/v1/custom-domains/{custom_domain_id}`
reads one, with its status and the records to publish.

## Keeping it

Clavia looks for the `TXT` record of every verified domain once a day (`$CLAVIA domains:check`). Leave the record
in place: a domain whose record stays missing for seven days is `lapsed`, switched off, and serves nothing until it
is proven again (`verifyCustomDomain`, as above). Meanwhile it keeps serving, and `failing_since` says since when its
record is missing. A domain that changed hands therefore stops serving your tenant within a week.

`DELETE /api/v1/custom-domains/{custom_domain_id}` stops the domain serving at once.

The audit trail records each step, the domain as its target: `custom_domain.created`, `custom_domain.verified`,
`custom_domain.lapsed` (by the system) and `custom_domain.deleted`, naming the domain, never the challenge.

## One issuer per host

Each host serving your tenant is an issuer of its own. Discovery at `login.acme.example` names
`https://login.acme.example` as its issuer, and every endpoint under it; discovery at `auth.acme.example.com` keeps
naming `https://auth.acme.example.com`. Both publish your tenant's keys, and sign with them.

So applications move one by one: an application configured with the custom domain's issuer signs people in there,
and the others go on as they were. What one host issues is used there alone:

- a code is redeemed at the token endpoint of the issuer that issued it, and its ID token names that issuer;
- a refresh token is refreshed at its issuer alone, and so is a device code polled and approved;
- a pushed request's `request_uri` is read at its issuer alone;
- a session belongs to the host whose cookie holds it; a back-channel logout token names the issuer the
  application signed in with, wherever the session was ended;
- introspection, asked at either host, names a token's own issuer (`iss`).

An API that validates your tenant's JWT access tokens itself accepts each issuer it serves applications of. The
Management API, SCIM and the Authorization API stay on `management.acme.example.com`: a custom domain is for the
sign-in pages and endpoints alone.

Some things belong to a host, and are made again on a custom domain:

- **Passkeys**: a passkey belongs to the host it was made on (its relying party id), so the passkeys people made on
  `auth.acme.example.com` are not offered on `login.acme.example`. They make one there.
- **Social and enterprise connections**: the address an identity provider sends people back to follows the host,
  so register the custom domain's callback with each provider
  (`https://login.acme.example/auth/social/{connection}/callback`), and the SAML service provider's metadata at
  `https://login.acme.example/auth/saml/{connection}/metadata` with each SAML identity provider.
- **Mail**: a link mailed while someone uses the custom domain points there; one an operator sends points at
  `auth.acme.example.com`.
