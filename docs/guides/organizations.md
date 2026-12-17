# Organizations

An application that serves companies (a reporting product sold to Initech and to Globex, say) keeps
those companies apart as **organizations**: each a group of the tenant's people, who may sign in to
the application on its behalf. This guide is for whoever sets them up: making an organization,
naming it, putting people in it, and taking them out.

Organizations are managed with your tenant's Management API, by a token carrying
`read:organizations`, `create:organizations`, `update:organizations` or `delete:organizations`. Each
tenant has its own organizations; nothing of one is visible from another tenant. After the upgrade
that brings them, run `$CLAVIA management-api:register` once in each tenant (with `--tenant`), then
grant the scopes to whoever needs them: a machine client from the shell
(`$CLAVIA clients:grant <client_id> --scope "read:organizations create:organizations"`, see
[Getting a token](getting-a-token.md#a-machine-client)), or the roles your operators hold (see
[Scopes and roles](scopes-and-roles.md)).

## What an organization is

An organization has:

- an **id**, `org_` and 16 letters and digits, which never changes: what a token will name;
- a **name**, unique in the tenant, what a person or a link types: 1 to 50 of `a-z`, `0-9`, `-` and
  `_`, starting with a letter or a digit;
- a **display name**, what pages show: up to 255 characters on one line, the name when none is given;
- **metadata**, facts you keep about it (a plan, a region, a customer number): a JSON object with the
  rules of a user's `app_metadata`, at most 16 KiB, five levels deep, keys of 1 to 64 letters, digits,
  `_` or `-`. Facts, never secrets.

Its **members** are people of the tenant, of any connection (a password, a social provider, an
enterprise directory), and a person may belong to several organizations. A tenant needs none: an
application that ignores organizations never meets one.

## Making one

With `create:organizations`:

```bash
curl -s https://management.example.com/api/v1/organizations \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "initech", "display_name": "Initech", "metadata": {"plan": "enterprise", "region": "eu"}}'
```

```json
{
  "id": "org_K4q8Zt2Lm6Xp9Wd3",
  "name": "initech",
  "display_name": "Initech",
  "metadata": {"plan": "enterprise", "region": "eu"},
  "created_at": "2026-03-09T10:00:00Z"
}
```

A name another organization has is `409`. A name or metadata the rules refuse is `422`, its `errors`
pointing at `/name` or `/metadata`; see [Errors](errors.md).

List them with `GET /api/v1/organizations`, newest first, searching the name and the display name with
`q` (see [Paging and search](paging-and-search.md)); read one with
`GET /api/v1/organizations/{organization_id}`.

## Renaming and describing

With `update:organizations`, `PATCH /api/v1/organizations/{organization_id}` changes the name, the
display name, or the metadata, which it replaces whole:

```bash
curl -s -X PATCH https://management.example.com/api/v1/organizations/org_K4q8Zt2Lm6Xp9Wd3 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "initrode", "display_name": "Initrode"}'
```

The id stays: a link or a person typing the old name finds nothing, but anything that kept the id still
names the same organization.

## Members

With `update:organizations`, add people by their user ids, a hundred at a time at most:

```bash
curl -s https://management.example.com/api/v1/organizations/org_K4q8Zt2Lm6Xp9Wd3/members \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"user_ids": ["3f8e2d1c-5b4a-4c9e-8d7f-6a5b4c3d2e1f", "9b2c7e4a-1d3f-4a6b-9c8e-2f1a0b3c4d5e"]}'
```

Adding a member again changes nothing. A user id that names nobody refuses the whole request (`404`),
so nobody is added in part. Take one person out with
`DELETE /api/v1/organizations/{organization_id}/members/{user_id}`; they stay an account of the tenant.

With `read:organizations` and `read:users`, `GET /api/v1/organizations/{organization_id}/members` lists
the members, most recently joined first, as accounts; with `read:organizations`,
`GET /api/v1/users/{user_id}/organizations` lists the organizations one person belongs to.

## Roles within an organization

A person may hold some of the tenant's roles within one organization alone: an editor of Initech's
reports, and nothing of Globex's. Inside the organization they hold their roles everywhere in the tenant
and those given there; outside it, the tenant's alone. Conferring authority needs `update:roles`, as
everywhere (see [Scopes and roles](scopes-and-roles.md)):

```bash
curl -s https://management.example.com/api/v1/organizations/org_K4q8Zt2Lm6Xp9Wd3/members/3f8e2d1c-5b4a-4c9e-8d7f-6a5b4c3d2e1f/roles \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"role_ids": ["rol_S4f9Gh2Jk7Lp3Qa1"]}'
```

Only a member is given a role there (`404` otherwise), and leaving the organization takes every role
given there. With `read:roles`, `GET` on the same address lists them;
`DELETE …/roles/{role_id}` takes one back, and a role held everywhere stays.

`GET /api/v1/users/{user_id}/permissions?organization={organization_id}`, with `read:users`, shows what
a person holds within an organization, and which roles grant each.

## Signing in for an organization

An application written for organizations asks for its tokens on behalf of one: Ada signs in to the
reporting product *for Initech*, and every token it is issued names Initech. Whether an application's
requests name an organization is the operator's decision, `organization_usage` on the client, with
`update:clients`:

- `deny`, the default: they never do. A request naming one is refused, and nothing else changes.
- `allow`: a request may name one; one naming none is for no organization.
- `require`: every request is for one.

```bash
curl -s -X PATCH https://management.example.com/api/v1/clients/acme-reports \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"organization_usage": "require"}'
```

The application names the organization with `organization`, its id or its name, at
`/oauth2/authorize`, `/oauth2/par` and `/oauth2/device/code`:

```text
https://auth.example.com/oauth2/authorize?response_type=code&client_id=acme-reports
  &redirect_uri=https%3A%2F%2Freports.example.com%2Fcallback&scope=openid%20profile
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
  &state=af0ifjsldkj&organization=initech
```

- An organization nobody has, or one named by an application whose usage is `deny`, is
  `invalid_request`, sent back to the application. So is any request for the Management API or the
  Authorization API, which answer for the whole tenant: a role given within an organization never
  counts towards them.
- Once the person has signed in, only a member is answered: anybody else gets `access_denied`.
- With `require` and no organization named, the person chooses among theirs on a page of the sign-in
  host, after signing in; somebody who belongs to none gets `access_denied`, and `prompt=none` gets
  `interaction_required`. A device must name one: its page lets the person allow or refuse, never
  choose.
- Roles are counted with those given within the organization (above), and the person's consent, when
  they are asked, is given for that organization alone.

Every token issued then names it: the ID token and a JWT access token carry `org_id` (its id, which
never changes) and `org_name` (its name), and so do introspection and userinfo. Check `org_id`, not the
name, which an operator may change. A refresh asks again whether the person is still a member, and
refuses (`invalid_grant`, nothing spent) when they are not; introspection then says the token is not
active, and userinfo refuses it. An API that checks a JWT on its own accepts it until it expires, as
after any revocation. No custom claim may be called `org_id` or `org_name`.

## In fine-grained authorization

An API whose authorization model declares `organization` (exactly `define member: [user]`) is told who
belongs to each organization: Clavia writes `organization:<organization id>#member@user:<user id>` in its
store as people join and leave, and takes them out when an organization is deleted. The model decides
what belonging means, for example `define viewer: [organization#member]` on a document. A condition may
read a person's organizations too, `clavia.subject.organizations`. See
[Fine-grained authorization](fine-grained-authorization.md).

## Its look

An organization can wear a look of its own on the pages of a request for it: a colour, page backgrounds and a logo,
over the application's and the tenant's. See [Branding](branding.md#an-organizations-look).

## Deleting

With `delete:organizations`, `DELETE /api/v1/organizations/{organization_id}` deletes the organization
and every membership of it, with the codes and tokens issued for it and the consents given for it. The
people stay, as accounts of the tenant.

## In the audit trail

Every change is recorded, by whoever made it: `organization.created`, `organization.updated` (naming
the fields changed, never their values), `organization.deleted`, `organization.member_added` and
`organization.member_removed` (naming the person). Read them with `GET /api/v1/audit-events`, or have
them sent to a webhook.
