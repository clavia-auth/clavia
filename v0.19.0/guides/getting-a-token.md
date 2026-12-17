# Getting a token

Every call to the Management API carries an access token issued **for the Management API**. Its
audience is the API's identifier, `https://management.example.com/api/v1/`, trailing slash
included. A token for another API is refused, whatever scopes it carries.

There are two ways to get one: a machine client asking as itself, or a person signing in.

## A machine client

A script, a back office or a provisioning job asks for a token with the client credentials grant.
This takes three commands on the server, run once by whoever operates it. `$CLAVIA` stands for
however you run the console: `docker compose exec php php bin/clavia`, for instance.

1. **Register the Management API**, once per deployment, and again after an upgrade that adds
   scopes:

   ```bash
   $CLAVIA management-api:register
   ```

2. **Create the client.** Its secret is printed once and stored hashed, so a lost secret means a new
   client:

   ```bash
   $CLAVIA clients:create-m2m "Reporting job"
   ```

   ```text
   Registered confidential client "Reporting job"
     client_id:     EXQQefLXZfX3jGqKZB3q7bw9nBvJU0kq
     client_secret: …
   ```

3. **Grant it what it needs**, and nothing more:

   ```bash
   $CLAVIA clients:grant EXQQefLXZfX3jGqKZB3q7bw9nBvJU0kq --scope "read:users read:clients"
   ```

   A client holds nothing until it is granted. Running `clients:grant` again replaces the grant,
   so fewer scopes take the others away. Without `--scope`, it grants every scope of the API.

The Management API is a system API, so its grants are written from the shell only. A grant on one
of your own APIs can also be written over the Management API, by a person:

```bash
curl -s -X PUT https://management.example.com/api/v1/clients/EXQQefLXZfX3jGqKZB3q7bw9nBvJU0kq/grants/rs_A7d2Kq9Lm4Xp1Zt8 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"scopes": ["reports:read"]}'
```

- **Only a person's token writes a grant**, one with `update:client_grants` from their roles, as the
  dashboard's is. A machine client's own token is refused (`403`) whatever its scopes: one that
  could write grants could widen its own access.
- **A system API is granted from the shell only** (`409` over HTTP): the Management API and the
  Authorization API administer the deployment.
- **Narrowing or removing a grant revokes** the client's tokens on that API (`DELETE` on the same
  address removes it), from the shell too. A JWT stays good where an API checks it alone, until it
  expires.
- **Reading grants** needs `read:client_grants`, a machine's token included:
  `GET /api/v1/clients/{client_id}/grants`, or `GET /api/v1/resource-servers/{resource_server_id}/grants`
  for the clients that may call an API.

Then ask for a token ([`POST /oauth2/token`](../openapi/authorization-server.yaml#tag/tokens/POST/oauth2/token)). The client
authenticates with HTTP Basic, and names the API in `audience`:

```bash
curl -s https://auth.example.com/oauth2/token \
  -u 'EXQQefLXZfX3jGqKZB3q7bw9nBvJU0kq:<client_secret>' \
  -d grant_type=client_credentials \
  -d audience=https://management.example.com/api/v1/
```

```json
{
  "access_token": "example-access-token-not-real-0000000000000",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read:users read:clients"
}
```

- **`audience` is required.** A machine token always names its API.
- **`scope` is optional.** Left out, the token carries the whole grant. Name fewer scopes to get
  a token that can do less. Asking for a scope outside the grant is refused, never narrowed:
  `{"error": "invalid_scope", "error_description": "The client may not request: delete:users."}`.
- **There is no refresh token.** When the token expires (`expires_in`, in seconds), ask for a new one.
- **The token is a string to pass along**, not to read: don't parse it.

From JavaScript, [`@clavia-auth/core`](https://github.com/clavia-auth/clavia-js-core)'s Management API client
does this itself: it asks for the token, keeps it until a minute before it expires, and calls the operations by
name (`createManagementClient({ issuer, baseUrl, audience, clientId, clientSecret })`).

A client created with `--third-party` is somebody else's machine. It can never be granted the
Management API.

### Proving itself with a key

Instead of a secret, a confidential client can prove itself with a key that never leaves it
(`private_key_jwt`, OpenID Connect Core §9, RFC 7523). Register the client with
`token_endpoint_auth_method: private_key_jwt` and its public key, as `jwks` or as the `jwks_uri` it publishes
them at (`POST /api/v1/clients`); it is given no secret. Then, at every endpoint that authenticates a client,
it sends a JWT it signs instead of HTTP Basic:

```bash
curl -s https://auth.example.com/oauth2/token \
  -d grant_type=client_credentials \
  -d audience=https://management.example.com/api/v1/ \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=<signed JWT>
```

- **The JWT names the client and this server**: `iss` and `sub` the client's id; `aud` the issuer
  (`https://auth.example.com`), or the URL of the token endpoint, as one string, never a list; at the pushed
  authorization request endpoint its own URL also counts.
- **It lives a few minutes and counts once**: `exp` at most five minutes ahead (`CLAVIA_CLIENT_ASSERTION_LIFETIME`),
  a fresh `jti` every time; one sent twice is refused.
- **Its header** says `typ: client-authentication+jwt` (or no `typ`), and an `alg` the key suits: `ES256`,
  `Ed25519`, `EdDSA` or `RS256` (`token_endpoint_auth_signing_alg_values_supported` in discovery).
- **Every refusal is the same `401 invalid_client`**, as a wrong secret's is; the server's log says which check
  failed.

## A person

People reach the Management API through the [dashboard](https://github.com/clavia-auth/clavia-dashboard).
It signs them in with the authorization code flow and holds their token on its own server.

A person's token carries only what **their roles** grant on the Management API (see
[Scopes and roles](scopes-and-roles.md)). Somebody with no role there is refused at sign-in
(`access_denied`). The first administrator is made from the shell:

```bash
$CLAVIA roles:create Administrator             # every Management API permission
$CLAVIA roles:assign Administrator you@example.com
```

After that, roles are managed through the API itself (`POST /api/v1/roles/{role_id}/users`), or the
dashboard.

An application of your own can do what the dashboard does. It must be a first-party client: a
third-party application never gets a token for the Management API. It sends the person to the
authorization endpoint ([`GET /oauth2/authorize`](../openapi/authorization-server.yaml#tag/browser/GET/oauth2/authorize)) with PKCE,
naming the API in `audience` and the permissions it needs in `scope`:

```text
https://auth.example.com/oauth2/authorize?response_type=code
  &client_id=<client_id>&redirect_uri=<registered redirect URI>
  &audience=https://management.example.com/api/v1/
  &scope=read:users%20update:users
  &code_challenge=<S256 challenge>&code_challenge_method=S256&state=<state>
```

It then redeems the code at `/oauth2/token`. The token's `scope` is what was asked for, cut to what
the person's roles hold. Check it rather than assuming it.

The SDKs do this for you: [`@clavia-auth/next`](https://github.com/clavia-auth/clavia-js-next),
[`@clavia-auth/effect`](https://github.com/clavia-auth/clavia-js-effect) and
[`@clavia-auth/core`](https://github.com/clavia-auth/clavia-js-core) sign the person in and keep their token on your
server, refreshed once at a time, and the core's Management API client then calls the API with it
(`createManagementClient({ baseUrl, accessToken })`). The PHP SDK is
[clavia-php](https://github.com/clavia-auth/clavia-php).

When the Management API's MFA policy is `required`, a token from a one-factor sign-in is refused
with `insufficient_user_authentication`. [Errors](errors.md#stepping-up) explains how to step up.

### Signed requests

An application can sign its authorization requests (RFC 9101), so that what it asked for is provably
its own. It registers its public keys first (`jwks`, with `PATCH /api/v1/clients/{client_id}`, scope
`update:clients`): RSA of at least 2048 bits, EC on P-256 or Ed25519, never a private key. Or it names
the https URL where it publishes them (`jwks_uri`), and rotates its keys by changing what that URL serves:
the server reads it when first needed, keeps it an hour, and reads it again when a request names a key it
has not seen, at most once a minute.

```json
{
  "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "reports-1", "x": "…", "y": "…"}]},
  "request_object_signing_alg": "ES256"
}
```

It then pushes the request ([`POST /oauth2/par`](../openapi/authorization-server.yaml#tag/tokens/POST/oauth2/par))
as one JWT, `request`, beside its `client_id` and credentials. The JWT's header names `typ:
oauth-authz-req+jwt` and the key's `kid`; its claims are the request's parameters, with `iss` and
`client_id` set to the client's id, `aud` to the issuer, and `nbf` and `exp` no more than an hour apart:

```json
{
  "iss": "<client_id>", "client_id": "<client_id>", "aud": "https://auth.example.com",
  "nbf": 1768471140, "exp": 1768471740,
  "response_type": "code", "redirect_uri": "<registered redirect URI>",
  "audience": "https://management.example.com/api/v1/", "scope": "read:users",
  "code_challenge": "<S256 challenge>", "code_challenge_method": "S256", "state": "<state>"
}
```

Only what the JWT says counts: any other parameter of the push is ignored. The answer's `request_uri`
goes to `/oauth2/authorize` with the `client_id`, as for any pushed request. An application that does
not push can send the same JWT to [`GET /oauth2/authorize`](../openapi/authorization-server.yaml#tag/browser/GET/oauth2/authorize)
instead, as `request` beside the `client_id`; it then travels through the browser, signed but readable. An object that does not
stand is refused with `invalid_request_object`, whatever is wrong with it; the server's log says what.
With `require_signed_request_object: true`, the application gets nothing without a signed request.

#### Encrypting a signed request

So that only the authorization server reads it, in the browser's address bar included, the application can
encrypt the signed JWT to the server (RFC 9101 §6.1) and send the result as `request` instead, pushed or by
value. The server's encryption keys are in its JWKS (`jwks_uri` in discovery), with `"use": "enc"`: take the
first, the active one. The JWE's protected header names it and how the content is encrypted:

```json
{"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "<kid of the use: enc key>", "cty": "JWT"}
```

`alg` is always `RSA-OAEP-256`; `enc` is one of `request_object_encryption_enc_values_supported` in
discovery (`A256GCM`, `A128GCM`, `A256CBC-HS512`, `A128CBC-HS256`). What it encrypts is the signed JWT as it
is, never its claims bare: an encrypted request that is not signed inside is refused. The server rotates its
encryption keys apart from its signing keys, and still reads a request encrypted to a key a week after it
left the JWKS, so an application that keeps the JWKS an hour, and reads it again on a refusal, never misses
one. A JWE that does not decrypt is the same `invalid_request_object`; an address that keeps sending them is
refused them for a while.

An application can declare what it encrypts with, as it declares its signing algorithm:
`request_object_encryption_alg` (`RSA-OAEP-256`) and `request_object_encryption_enc` (one of the four), with
`PATCH /api/v1/clients/{client_id}` or at registration. A request encrypted otherwise is then refused. Declaring
`request_object_encryption_alg` alone means `A128CBC-HS256` (OpenID Connect Dynamic Client Registration §2), so
an application encrypting with `A256GCM` declares both.

## Which applications may act for people

By default any application that may name an API can ask for a token for it on a person's behalf, and the
token carries what the person's roles hold there. To choose which applications may, and cap what each
carries, give each one a **user grant**, then switch the API's `user_access` to `granted`:

```bash
# What the reporting front end may carry for the people it acts for
curl -s -X PUT https://management.example.com/api/v1/clients/<client_id>/user-grants/rs_A7d2Kq9Lm4Xp1Zt8 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"scopes": ["reports:read"]}'

# Then admit only granted applications
curl -s -X PATCH https://management.example.com/api/v1/resource-servers/rs_A7d2Kq9Lm4Xp1Zt8 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"user_access": "granted"}'
```

- **Grant first, then switch.** On an `all` API, user grants are kept but not read, so you can prepare them.
  The switch revokes the tokens held for people by every application without one, and those wider than
  the grant of the application holding them.
- **On a `granted` API**, an application without a user grant is refused at the authorization endpoint
  (`access_denied`, before anyone signs in), and one asking beyond its grant gets `invalid_scope`. A grant
  removed or narrowed later takes effect at the next token, a refresh included, and revokes the tokens
  already issued for people there.
- **A user grant only takes away.** The token still carries no more than the person's roles hold and what
  they consented to.
- **The same rules as client grants**: written by a person holding `update:client_grants`, read with
  `read:client_grants` (`GET /api/v1/clients/{client_id}/user-grants`, or
  `GET /api/v1/resource-servers/{resource_server_id}/user-grants`). A system API's are written from the
  shell: `$CLAVIA clients:grant <client_id> --audience <identifier> --for-people --scope "…"`, and
  `$CLAVIA apis:user-access <identifier> granted`.

## Using the token

Send it in the `Authorization` header, and only there. A token in the query string or the body is
ignored, and the request is refused as if it carried none:

```bash
curl -s https://management.example.com/api/v1/users \
  -H "Authorization: Bearer $TOKEN"
```

A token bound to a key with DPoP goes as `Authorization: DPoP` instead, with a proof. See
[DPoP-bound tokens](dpop.md).
