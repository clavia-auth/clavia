# Tenants

One Clavia instance can serve several **tenants**, each an identity provider of its own. This guide is
for whoever operates the instance: what a tenant is, creating one and handing it over, its hosts and
their certificates, renaming and deleting it.

Tenants are managed with the system tenant's Management API, at `management.example.com`, by a token
carrying `read:tenants`, `create:tenants`, `update:tenants` or `delete:tenants`. Those four scopes
exist on the system tenant alone: on any other tenant's host the operations answer `404`, and no other
tenant's Management API can grant them. They are granted from the shell, as any scope of the
Management API is: run `$CLAVIA management-api:register` once after the upgrade that brings them, then
`$CLAVIA clients:grant <client_id> --scope "read:tenants create:tenants"` (see
[Getting a token](getting-a-token.md#a-machine-client)).

## What a tenant is

A tenant has its own accounts, connections, clients, APIs, roles, signing and encryption keys, and
audit trail. Nothing of one is visible from another: a token issued by one tenant is unknown to every
other, and no answer names another tenant.

Each tenant has a **slug**, a DNS label, from which its addresses are made (`example.com` standing for
your `CLAVIA_ROOT_DOMAIN`):

| | The `acme-reports` tenant | The system tenant |
|---|---|---|
| Issuer | `https://auth.acme-reports.example.com` | `https://auth.example.com` |
| Sign-in, OAuth 2.1 and OpenID Connect | `auth.acme-reports.example.com` | `auth.example.com` |
| Management API, SCIM, Authorization API | `management.acme-reports.example.com` | `management.example.com` |
| Its Management API's identifier | `https://management.acme-reports.example.com/api/v1/` | `https://management.example.com/api/v1/` |

The **system tenant** is the instance's own, the deployment as it was before tenants: it has no slug,
its hosts are the instance's, and it cannot be deleted. It manages the other tenants, never what is
in them.

An application of a tenant names that tenant's issuer, and finds everything else in its discovery
document, `/.well-known/openid-configuration` on the tenant's auth host.

## Creating a tenant

With `create:tenants`:

```bash
curl -s https://management.example.com/api/v1/tenants \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"slug": "acme-reports", "name": "Acme Reports", "administrator": {"email": "ada@example.com"}}'
```

```json
{
  "id": "8d1f4b6e-2a7c-4e93-b5d0-6c3a9f1e7b24",
  "slug": "acme-reports",
  "name": "Acme Reports",
  "system": false,
  "issuer": "https://auth.acme-reports.example.com",
  "hosts": {
    "auth": "auth.acme-reports.example.com",
    "management": "management.acme-reports.example.com"
  },
  "created_at": "2026-03-09T10:00:00Z",
  "bootstrap_client": {
    "client_id": "Tq7wN2kP9xL4mR8vB3cZ6hJ1dF5gS0aY",
    "client_secret": "example-bootstrap-secret-not-a-real-one-000"
  },
  "invitation": "sent"
}
```

- **`slug`** is 3 to 40 of `a-z`, `0-9` and `-`, neither starting nor ending with `-`. Labels the
  infrastructure needs (`auth`, `management`, `www`, `api`, `admin`, `system`…) are refused, and so is
  anything else that is not a plain DNS label: `422` at `/slug`. A slug another tenant has is `409`.
  **It never changes**: it is in the issuer, which every application of the tenant holds exactly.
- **`name`** is your word for it, 1 to 100 characters, and can change.
- **`administrator`** is optional (see [The first administrator](#the-first-administrator)).

The tenant comes ready to use, all of it made in one transaction: a default pool of accounts
(`password`), its Management API (and its Authorization API, where the instance names an OpenFGA with
`CLAVIA_FGA_URL`), its signing keys, encryption keys and SAML service provider keys, and the bootstrap
client. The new tenant's trail records these as the system's acts; the system tenant's records
`tenant.created`.

`GET /api/v1/tenants` lists the tenants, newest first, the system tenant included, with the usual
[paging and search](paging-and-search.md) (`q` searches the slug and the name; `ids` names several);
`GET /api/v1/tenants/{tenant_id}` reads one. Both need `read:tenants`.

### The bootstrap client

`bootstrap_client` is a first-party machine client of the **new** tenant, granted every permission of
its Management API. **`client_secret` is shown once**: store it now, it is kept only as a hash.

The system tenant's token reaches nothing of the new tenant's. To administer it, ask the new tenant's
token endpoint for a token for its own Management API:

```bash
curl -s https://auth.acme-reports.example.com/oauth2/token \
  -u 'Tq7wN2kP9xL4mR8vB3cZ6hJ1dF5gS0aY:<client_secret>' \
  -d grant_type=client_credentials \
  -d audience=https://management.acme-reports.example.com/api/v1/
```

Then call `https://management.acme-reports.example.com/api/v1/` as every other guide calls
`management.example.com`: create its clients, its APIs, its connections, its people. Grant your own
clients only what they need, and keep the bootstrap client for setting the tenant up, as you would a
root password.

### The first administrator

With `administrator`, an account is made in the tenant's default pool, without a password, holding an
`administrator` role with every permission of the tenant's Management API. Once the tenant exists, the
address is mailed an invitation to choose a password, its link on the tenant's auth host.
`invitation` says how it went:

| `invitation` | Meaning |
|---|---|
| `sent` | The invitation was mailed. |
| `failed` | The mail could not be sent. The tenant and the account exist all the same: send it again with the tenant's own `POST /api/v1/users/{user_id}/password-reset`, and the bootstrap client's token. |
| `null` | No administrator was asked for. |

## Hosts and certificates

Each tenant needs its two hosts, `auth.{slug}.example.com` and `management.{slug}.example.com`, to
resolve to the instance's edge, and a certificate for each. A wildcard certificate for `*.example.com`
covers one label only, so it does not cover `auth.acme-reports.example.com`: give each tenant DNS
records and a certificate of its own (`*.acme-reports.example.com` covers both), as you gave the
instance its own.

Until both resolve and the certificate is in place, nobody reaches the tenant, its sign-in pages or the
invitation's link. On-demand certificates at the edge, obtained the first time a tenant's host is
reached and only for the hosts of a tenant that exists, come in a later release; `docs/PRODUCTION.md`
will describe them once they are built.

A host that names no tenant (one deleted, a typing error) answers `404`.

## Renaming

With `update:tenants`:

```bash
curl -s -X PATCH https://management.example.com/api/v1/tenants/8d1f4b6e-2a7c-4e93-b5d0-6c3a9f1e7b24 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "Acme Reports Europe"}'
```

`PATCH /api/v1/tenants/{tenant_id}` takes the name alone. The slug is not a field: a tenant that needs
another slug is a new tenant, with a new issuer.

## Keys at the provider

With a key management service (`CLAVIA_SIGNING_BACKEND` naming AWS KMS, Google Cloud KMS or Azure Key Vault),
the system tenant's keys are at the provider, named by the settings; every other tenant's are this server's, in
its own rows, unless you name them at the same provider. `PUT /api/v1/tenants/{tenant_id}/keys` (`update:tenants`)
does, by usage: `signing` (its tokens), `encryption` (the keys its clients encrypt request objects to), and the SAML
service provider's pair, `saml_signing` and `saml_encryption`, on the provider of `CLAVIA_SAML_KEY_BACKEND`.

```http
PUT /api/v1/tenants/{tenant_id}/keys HTTP/1.1
Host: management.example.com
Authorization: Bearer eyJ…
Content-Type: application/json

{"signing": {"active": "arn:aws:kms:eu-west-1:111122223333:key/9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"}}
```

Each usage names its active key, the next one (published before it signs, for relying parties that pin keys) and
the retired ones still published or still decrypting. A usage named replaces that usage's keys; one left out is
unchanged. Rotating is yours, as for the system tenant: name the next key as active and the old one as retired,
and drop a retired key once no token it signed is alive.

- **Each new reference is checked first**: in the provider's form (a key version, never an alias), its public key
  read (RSA, 2048 bits or more), and for a signing key one signature made and verified. One that fails is `422` at
  its member, such as `/signing/active`.
- **A key is one tenant's**: one another tenant holds, or one the system tenant's settings name, is `409`, however
  its reference is spelled (a key's id or its ARN): keys are compared by their public halves. One key named for two
  usages is `422`. The provider account is the instance's: only the system tenant's operators name its keys.
- **Once a usage's keys are at the provider, they stay there.** The tenant's own keys of that usage are no longer
  published, and its key operations (`keys:rotate`, `POST /api/v1/signing-keys/rotate`…) answer `409`, as the
  system tenant's do.
- **The SAML pair goes together**: both keys, and a next key for both or neither.

`GET /api/v1/tenants/{tenant_id}/keys` (`read:tenants`) reads them back. Each change is recorded as
`tenant.updated` in the system tenant's trail, naming the usages, never a reference.

## Deleting

With `delete:tenants`, and `confirm=delete`, which is required:

```bash
curl -s -X DELETE 'https://management.example.com/api/v1/tenants/8d1f4b6e-2a7c-4e93-b5d0-6c3a9f1e7b24?confirm=delete' \
  -H "Authorization: Bearer $TOKEN"
```

`DELETE /api/v1/tenants/{tenant_id}` without it is `400`, and deletes nothing. With it, the answer is
`204`, and the tenant is gone with everything of it, in one transaction: its accounts, clients, APIs,
roles, connections, tokens, keys and audit trail. Its OpenFGA stores are deleted after, best effort.

- **It cannot be undone.** Export what you need to keep first (`POST /api/v1/jobs/users-exports`, on the
  tenant's own Management API).
- **Its hosts answer `404` from then on**, and every token it issued is unknown to this server. A JWT
  access token an API checks on its own stays good there until it expires. Remove the tenant's DNS
  records and certificates when you will.
- **The system tenant keeps the record**: `tenant.deleted`, in its own trail.
- **The system tenant cannot be deleted** (`409`).

## From the shell

The console does the same, and runs any command in one tenant's scope:

```bash
$CLAVIA tenants:create acme-reports "Acme Reports" --administrator=ada@example.com   # prints the bootstrap client once
$CLAVIA tenants:list
$CLAVIA tenants:delete acme-reports --confirm
$CLAVIA roles:list --tenant=acme-reports
```

Every command takes `--tenant=<slug>`, and runs in the system tenant without it: the commands that set
up one tenant (`keys:rotate`, `clients:grant`, `roles:assign`…) act on the tenant named. A slug no
tenant has is refused.
