# Paging and search

## Pages

A list that can grow without bound answers one page at a time:

```bash
curl -s 'https://management.example.com/api/v1/users?page=2&per_page=2' \
  -H "Authorization: Bearer $TOKEN"
```

```json
{
  "items": [
    {"id": "0ce5e83d-dc05-4a31-a869-4eba42aaab18", "email": "ada@example.com", "…": "…"}
  ],
  "total": 3,
  "page": 2,
  "per_page": 2
}
```

| Parameter | Default | Range |
|---|---|---|
| `page` | `1` | from 1 |
| `per_page` | `50` | 1 to 100 |

- **`total`** counts every item matching the request, across all pages.
- **Lists are newest first.**
- **A page past the end is not an error.** It comes back with no `items` and the same `total`.
- **Out of range is refused, not adjusted.** `per_page=500` is `400`, never quietly cut to 100.

To read everything, ask for pages until `page × per_page ≥ total`:

```bash
page=1
while :; do
  body=$(curl -s "https://management.example.com/api/v1/users?per_page=100&page=$page" \
    -H "Authorization: Bearer $TOKEN")
  echo "$body" | jq -c '.items[]'
  [ $(( page * 100 )) -ge $(echo "$body" | jq .total) ] && break
  page=$(( page + 1 ))
done
```

Pages are counted from the newest item, so an item created while you read shifts the rest by one,
and you may see an item twice. Deduplicate by `id` when that matters. To copy a whole connection's
accounts, an export (`POST /api/v1/jobs/users-exports`) is the better tool.

A collection that is small by nature, such as a user's roles (`GET /api/v1/users/{user_id}/roles`) or
passkeys, is a plain JSON array with no paging.

## Search

The lists of users, clients, APIs, roles, initial access tokens and provisioning tokens take `q`:

```bash
curl -s 'https://management.example.com/api/v1/users?q=@example.com' \
  -H "Authorization: Bearer $TOKEN"
```

`q` matches a **case-insensitive substring**, taken literally: `%` and `_` are ordinary characters,
not wildcards. It is at most 200 characters. It looks at:

| List | Fields searched |
|---|---|
| `GET /api/v1/users` | `email` |
| `GET /api/v1/clients` | `client_id`, `name` |
| `GET /api/v1/resource-servers` | `identifier`, `name` |
| `GET /api/v1/roles` | `name`, `description` |
| `GET /api/v1/initial-access-tokens` | `description` |
| `GET /api/v1/provisioning-tokens` | `description` |

`total` counts the matches, and paging works on them as on any list.

## Filters

A few lists take filters of their own, listed with each operation in the reference:

- **The audit trail** (`GET /api/v1/audit-events`) filters on `type`, `outcome`, `actor_user_id`,
  `client_id`, `target_type` and `target_id`, between `since` and `until`, and on `amr`: the events
  whose `details.amr` lists a way of signing in (RFC 8176), one of `pwd`, `otp`, `hwk`, `swk`, `user`,
  `ext` and `mfa`, exactly as written.
- **Users** (`GET /api/v1/users`) filter on when they were created, between `created_since` and
  `created_until`.
- **Clients** (`GET /api/v1/clients`) filter on how they registered themselves: `registration=open`
  or `protected`.
- **Roles** (`GET /api/v1/roles`) filter on an API: `resource_server` names it by id
  (`rs_A7d2Kq9Lm4Xp1Zt8`), and the roles granting at least one of its permissions are listed.
- **Initial access tokens** (`GET /api/v1/initial-access-tokens`) filter on their `state`: `active`,
  `expired`, `used_up` or `revoked`, as each is now. The state is the one the list shows: a token
  revoked and used up is `revoked`, one expired and used up is `expired`.
- **Provisioning tokens** filter on their `connection`.

Filters combine: an item must match all of them to be listed. A period runs from its start, included,
to its end, excluded, so consecutive periods count each item once. Its instants are RFC 3339
date-times with an offset (`2026-03-02T00:00:00Z`, `2026-03-02T01:00:00+01:00`); anything else is
`400`, and a period that ends before it starts is `422`.

## Counting

`total` counts every item matching, whatever the page, so a page of one item answers "how many" in one
call. How many accounts joined in a week:

```bash
curl -s 'https://management.example.com/api/v1/users?created_since=2026-03-02T00:00:00Z&created_until=2026-03-09T00:00:00Z&per_page=1' \
  -H "Authorization: Bearer $TOKEN" | jq .total
```

And the share of the week's sign-ins a second factor completed, two totals over the same period:

```bash
since=2026-03-02T00:00:00Z
all=$(curl -s "https://management.example.com/api/v1/audit-events?type=authentication.succeeded&since=$since&per_page=1" \
  -H "Authorization: Bearer $TOKEN" | jq .total)
mfa=$(curl -s "https://management.example.com/api/v1/audit-events?type=authentication.succeeded&amr=mfa&since=$since&per_page=1" \
  -H "Authorization: Bearer $TOKEN" | jq .total)
echo "$mfa of $all"
```

`mfa` is in `amr` whenever more than one factor was used: a password and an app's code, or a passkey
that checked who held it. The trail keeps events for `CLAVIA_AUDIT_RETENTION_DAYS`, so it counts no
further back.

Some counts come with each item instead, worked out for the page in one go: a role's `user_count` is
how many people hold it, so a page of roles says it for each without reading their holders.

## Several by id

The lists of users, clients and roles take `ids`, to read the ones you hold ids for in one request
rather than one each: the subjects of a page of relationships
(`GET /api/v1/resource-servers/{resource_server_id}/authorization/relationships`), say, which name
people as `user:<id>`, applications as `client:<id>` and roles as `role:<id>#member`. Send each id as
a parameter of its own:

```bash
curl -s 'https://management.example.com/api/v1/users?ids=3f8e2d1c-5b4a-4c9e-8d7f-6a5b4c3d2e1f&ids=0ce5e83d-dc05-4a31-a869-4eba42aaab18' \
  -H "Authorization: Bearer $TOKEN"
```

- **Repeat `ids`, never join them with commas.** A client id may hold a comma, so `ids=a,b` is the
  one id `a,b`.
- **At most 100, none twice**, each in the form of its kind (a user's UUID, a role's `rol_…`);
  anything else is `400` at `ids`.
- **An id that names nothing is left out, not refused.** `total` counts what was found, so a
  person deleted since the relationship was written is simply missing.
- **The list's own scope and parameters apply**: `read:users`, `read:clients` or `read:roles`; and
  `q`, `registration` and the page. Ask for `per_page=100` to have every match on one page.

## Parameters are exact

Every parameter is read exactly as the reference describes it:
- one the operation doesn't take is refused (`400`, `"Is not a parameter of this operation."`);
- a parameter sent twice is refused (`400`), but for a list such as `ids`, which is sent once per value;
- a number is digits only: `per_page=02` is `"Must be an integer."`.

So a misspelt `per-page` fails at once, instead of silently giving 50 items.
