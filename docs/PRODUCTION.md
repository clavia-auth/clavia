# Running Clavia in production

This guide takes a release of Clavia to production, with Docker Compose on one host or with the
Helm chart on Kubernetes. Both are in [`deploy/`](../deploy): the
[Compose file](../deploy/compose/compose.yaml) and the [chart](../deploy/helm/clavia). Every
setting is declared and documented in
[`src/Configuration/Settings.php`](../src/Configuration/Settings.php).

## 1. What you deploy

```
 browsers, applications,         ┌──────────────────────── auth.{domain} ───────────┐
 directories, identity providers │  sign-in, OAuth 2.1, OpenID Connect, SAML        │
             │                   ├──────────────────────── management.{domain} ─────┤
             ▼                   │  Management API, SCIM, the dashboard             │
       ┌───────────┐  FastCGI    └──────────────────────────────────────────────────┘
       │   Caddy   │───────────▶ PHP-FPM (ghcr.io/clavia-auth/clavia)  ──▶ PostgreSQL 17
       │  (edge)   │                                                   ──▶ Redis 7
       │           │                                                   ──▶ OpenFGA, optional (§8)
       └───────────┘───────────▶ the dashboard (ghcr.io/clavia-auth/clavia-dashboard)
                                 the scheduled commands (bin/clavia …, every minute and daily)
```

- **Two hosts, both required**: `auth.{domain}` and `management.{domain}`. Their separation is a
  security property: a script injected on one can reach nothing on the other. Serve them as two
  origins, never one under the other's path.
- **Two more per tenant** (`docs/guides/tenants.md`): a tenant other than the system one is served at
  `auth.{slug}.{domain}` and `management.{slug}.{domain}`, its own OpenID provider. They follow the
  same rules as the system tenant's two, and a host no tenant has is refused.
- **Caddy** terminates TLS (or sits behind an Ingress that does), serves the sign-in pages' static
  files, and sends everything else to PHP-FPM. It is the one place that decides a request's client
  address: the application believes no forwarded header.
- **PHP-FPM** is share-nothing: run as many as you like behind one Caddy, or one pod each. Its image,
  and the dashboard's, is published for `linux/amd64` and `linux/arm64` (Graviton, Ampere, Apple
  silicon) from 0.6.1.
- **PostgreSQL** holds everything durable: accounts, clients, tokens, keys sealed with the postgres
  backend, the audit trail. **Redis** holds what is short-lived: sessions, challenges, throttling.
  Losing Redis signs everyone out and corrupts nothing.
- **OpenFGA**, only for fine-grained authorization (§8), holds the relationship graph of the APIs
  that use it, in a PostgreSQL of its own. Only Clavia calls it.
- **The scheduled commands** each exit when done:

  | Command | When | What |
  |---|---|---|
  | `bin/clavia jobs:run` | every minute | queued bulk jobs on the users (imports, exports) |
  | `bin/clavia webhooks:deliver` | every minute | the webhook deliveries due, within 50 seconds |
  | `bin/clavia fga:sync` | every minute | identity changes OpenFGA has not taken yet; nothing while `CLAVIA_FGA_URL` is unset |
  | `bin/clavia audit:purge` | daily | audit events older than `CLAVIA_AUDIT_RETENTION_DAYS` |
  | `bin/clavia clients:purge-unused` | daily | self-registered clients never used |
  | `bin/clavia domains:check` | daily | each custom domain's `TXT` record; a domain missing it for seven days is switched off; nothing while `CLAVIA_CUSTOM_DOMAINS` is off |

  Running one twice at once is safe. The Compose file runs them from its `scheduler` service, and
  the chart as CronJobs.

## 2. Before you start

- **DNS**: `auth.{domain}` and `management.{domain}` point at the host (Compose) or the Ingress
  (Kubernetes); so do each tenant's two hosts. A wildcard record `*.{domain}` covers one label, never
  `auth.{slug}.{domain}`: give each tenant its two records, or a wildcard of its own,
  `*.{slug}.{domain}`, when it is made. Both must resolve to a **public** address from the server itself too: every URL
  Clavia calls on an operator's say-so is refused when it resolves to a private one, and the
  dashboard's back-channel logout URI is on `management.{domain}`. Split-horizon DNS that answers a
  private address inside your network blocks it.
- **PostgreSQL 17** and **Redis 7**: the Compose file runs both, or point the settings at managed
  ones.
- **A mail server** (SMTP with STARTTLS, or SMTPS on 465), unless you sign nobody in by email: then
  `CLAVIA_EMAIL_BACKEND=none`.
- **For the signing keys, a KMS** (AWS KMS, Google Cloud KMS or Azure Key Vault) if you can (see §4).
- **For fine-grained authorization**, if your APIs will use it: OpenFGA. The Compose file can run it;
  on Kubernetes it is yours, like the databases (§8).

## 3. Settings and secrets

`CLAVIA_ENV=production` makes the server refuse to start, with exit code 78 and the reason, on
any of these:

- an issuer that is not https;
- `CLAVIA_SESSION_COOKIE_SECURE=false`;
- `CLAVIA_EMAIL_BACKEND=console`;
- `CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES=true`;
- `CLAVIA_DEV_AUTOLOGIN_EMAIL`;
- `CLAVIA_AWS_KMS_ENDPOINT_URL`;
- no `CLAVIA_POSTGRES_APP_PASSWORD` (or `CLAVIA_DATABASE_URL`), or the same role for the application and
  the migrations.

And it refuses to work, at its first query, as a database role that row-level security would not bind
(§3.1).

It warns about the postgres signing backend. `bin/clavia config` prints every setting as the server
sees it, with secrets masked.

| Setting | Notes |
|---|---|
| `CLAVIA_ROOT_DOMAIN` | The domain. The issuer is `https://auth.{domain}` |
| `CLAVIA_ENV` | `production` |
| `CLAVIA_SECRET_ENCRYPTION_KEY` | Seals the secrets stored in the database: signing keys with the postgres backend, OpenID Connect client secrets, webhook secrets, TOTP seeds. `bin/clavia secrets:generate-key` prints a whole `CLAVIA_SECRET_ENCRYPTION_KEY=…` line. **Keep a copy out of the server and out of its backups**: without it, what it sealed cannot be read back, and with a backup it opens everything |
| `CLAVIA_DATABASE_URL` | The application's connection, as its own role (§3.1): `postgresql://clavia_app:password@host:5432/clavia`. Add `?sslmode=verify-full&sslrootcert=/path/to/ca.pem` for TLS to the database. Or the separate `CLAVIA_POSTGRES_HOST`, `_PORT`, `_DB`, with `CLAVIA_POSTGRES_APP_USER` (`clavia_app`) and `CLAVIA_POSTGRES_APP_PASSWORD` |
| `CLAVIA_DATABASE_MIGRATION_URL` | The migrations' connection (`db:migrate`, `db:status`), as the owner of the tables. Or `CLAVIA_POSTGRES_USER` and `CLAVIA_POSTGRES_PASSWORD` with the same host parts |
| `CLAVIA_REDIS_URL` | `redis://[user:password@]host:6379/0`, or `rediss://` for TLS |
| `CLAVIA_EMAIL_BACKEND`, `CLAVIA_EMAIL_FROM`, `CLAVIA_SMTP_*` | `smtp`, or `none` |
| `CLAVIA_TRUSTED_PROXIES` | Leave empty: Caddy reports the client address to PHP itself |
| `CLAVIA_FGA_URL`, `CLAVIA_FGA_API_KEY` | Fine-grained authorization (§8). Unset, it is off. The key is a secret |

Keep secrets in a secret store: Compose's `.env` file, readable by root only, or a Kubernetes
Secret. Never put them in a values file, an image or a repository.

### 3.1 The application's database role

Clavia keeps each tenant's rows apart with PostgreSQL's row-level security, which binds neither a
superuser, nor a role with `BYPASSRLS`, nor the owner of a table (or a member of the owner's role). So
two roles connect:

- **the owner**, which creates the tables: the migrations alone use it (`CLAVIA_DATABASE_MIGRATION_URL`);
- **the application's role**, which owns nothing and is bound by every policy (`CLAVIA_DATABASE_URL`).
  Clavia refuses to work as any other: its first query fails, naming why.

The Compose kit's `db` service creates the application's role when its volume is first made. Anywhere
else (a managed database, a volume older than 0.17), create it once, as a role that may create roles:

```sql
CREATE ROLE clavia_app LOGIN PASSWORD '…' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
```

Never grant it the owner's role, and keep the owner's credentials where the migrations run alone: the
Compose kit blanks them in `php` and `scheduler`, and the chart gives `migrations.existingSecret` to the
migrate Job only. A server that holds them is one compromise away from every tenant's rows.

`bin/clavia db:migrate` grants the application's role what the application does with rows
(`SELECT`, `INSERT`, `UPDATE`, `DELETE`, the sequences), on the tables of today and, by default
privileges, of tomorrow, and nothing of the migration history; it does so on every run, and refuses to
migrate while the role is missing.

## 4. Signing keys

Every token is signed through the backend `CLAVIA_SIGNING_BACKEND` names.

- **`aws-kms`, `gcp-kms`, `azure-key-vault`**: the private key never leaves the provider. Create an
  asymmetric signing key (RSA 2048 or more for RS256, or P-256 for ES256), and name **a key
  version**, never an alias, in `CLAVIA_SIGNING_KEY_REF`. With AWS, the server's role needs
  `kms:Sign` and `kms:GetPublicKey` on that key, and nothing else. Nothing calls the provider at
  boot.
- **`postgres`** (the default): the key is generated by the server and sealed in the database with
  `CLAVIA_SECRET_ENCRYPTION_KEY`. Anyone holding a backup and that key can mint tokens, hence the
  warning. Create the first key with `bin/clavia keys:generate`.

**Rotating.**
- With a KMS, in two steps, so relying parties that pin keys or certificates get the new key
  before it signs:
  1. **Name a next key.** Create a new key version and set it as `CLAVIA_SIGNING_NEXT_KEY_REF`.
     It is published in the JWKS, with its certificate, and signs no token. The server's role
     needs `kms:Sign` on it too: the key signs its own certificate.
  2. **Promote it**, when relying parties have had time to add it: move it to
     `CLAVIA_SIGNING_KEY_REF`, list the old reference in `CLAVIA_SIGNING_RETIRED_KEY_REFS` until
     every token it signed has expired (at least the longest token lifetime plus the JWKS cache's
     hour), and name a new next key in `CLAVIA_SIGNING_NEXT_KEY_REF`, or leave it unset.

  Skipping step 1 works as rotations always did: the new key signs at once, and relying parties
  that refetch the JWKS on an unknown `kid` find it.
- With postgres: run `bin/clavia keys:rotate`. It promotes the **next key**, which has been in the
  JWKS since it was made, keeps the old key published for that long by itself, and makes a new next
  key. Give relying parties that pin keys or certificates the next key ahead of time
  (`bin/clavia keys:list`, or its certificate from the dashboard). A server upgraded from a release
  without next keys has none until you run `bin/clavia keys:generate --next`.

**A key that may be compromised.** With postgres, run `bin/clavia keys:rotate --revoke` (or
`POST /api/v1/signing-keys/rotate` with `{"revoke": true}`, which needs `delete:signing_keys`): a fresh
key signs at once, the active and next keys leave the JWKS straight away, and every JWT access token
the active key signed is refused here. A key found compromised after it was rotated away is revoked
with `bin/clavia keys:revoke <kid>`. Relying parties that cached the JWKS keep a revoked key until their
copy expires, at most an hour; APIs that validate JWT access tokens on their own accept them until then
or until `exp`. With a KMS, remove the key from `CLAVIA_SIGNING_RETIRED_KEY_REFS` and disable it at the
provider.

**Certificates.** Each key gets a self-signed X.509 certificate, published in the JWKS (`x5c`) and
listed by the Management API with its fingerprints, for relying parties that are configured with a
certificate. It is signed by the key itself, once, while the key is active: with a KMS, that is one
`kms:Sign` call more per key, the first time the JWKS is served after it becomes the reference.

**Encryption keys** (`use: enc` in the JWKS) are the keys a client encrypts a request object to (RFC 9101
§6.1, RSA-OAEP-256), apart from the signing keys and rotated apart from them. With postgres, create them once
with `bin/clavia encryption-keys:generate` (an active key and a next one, both published), and rotate with
`bin/clavia encryption-keys:rotate`: the next key takes over, the old one leaves the JWKS at once and still
decrypts for `CLAVIA_ENCRYPTION_KEY_GRACE_DAYS` (seven by default), and a new next key is made.
`encryption-keys:list` shows them; the Management API does the same at `/api/v1/encryption-keys`. A server
upgraded from 0.12 has none until you generate them, and nothing needs them until a client encrypts.

With a KMS (`aws-kms`, `gcp-kms`, `azure-key-vault`), the encryption key lives at the same provider as the
signing key and never leaves it. Create an RSA key (2048 bits or more) made to decrypt with OAEP over SHA-256,
and name **a key version**, never an alias, in `CLAVIA_ENCRYPTION_KEY_REF`:
- AWS: key usage `ENCRYPT_DECRYPT`, key spec `RSA_2048` or larger, offering `RSAES_OAEP_SHA_256`. The server's
  role needs `kms:Decrypt` and `kms:GetPublicKey` on it, and nothing else.
- Google Cloud: purpose `ASYMMETRIC_DECRYPT`, algorithm `RSA_DECRYPT_OAEP_*_SHA256`. The server's account needs
  `cloudkms.cryptoKeyVersions.useToDecrypt` and `viewPublicKey` on the version.
- Azure Key Vault: an RSA key whose permitted operations include `decrypt`; the server's identity needs the
  `decrypt` and `get` key permissions.

Leave it unset and no encryption key is published: clients encrypt nothing. **Rotating** is moving the
references: name a new key version in `CLAVIA_ENCRYPTION_NEXT_KEY_REF` (published beside the active key); later
make it `CLAVIA_ENCRYPTION_KEY_REF`, and list the old one in `CLAVIA_ENCRYPTION_RETIRED_KEY_REFS` for a week, as
long as `CLAVIA_ENCRYPTION_KEY_GRACE_DAYS` keeps a postgres key decrypting: it is published no more and still
decrypts what clients encrypted to the JWKS they had cached. The Management API's encryption key operations
answer `409`: the keys are the provider's. A provider that cannot be read takes the encryption keys out of the
JWKS, never the signing keys, and the server logs a warning.

**Every other tenant's keys** are in the database, sealed with `CLAVIA_SECRET_ENCRYPTION_KEY`, unless you name them at
the same provider: `PUT /api/v1/tenants/{tenant_id}/keys` from the system tenant (the guide, *Tenants*), with the
instance's credentials, each reference checked before it is saved. Give the instance's identity the same permissions
on those keys.

**SAML connections** have keys of their own, a signing key and an encryption key, behind
`CLAVIA_SAML_KEY_BACKEND`.
- `postgres`: create them once with `bin/clavia saml-keys:generate`, and roll them over with
  `saml-keys:rotate` (`docs/design/saml-connections.md` §2).
- A KMS: name them with `CLAVIA_SAML_SIGNING_KEY_REF` and `CLAVIA_SAML_ENCRYPTION_KEY_REF`.

## 5. With Docker Compose

On a host with Docker, ports 80 and 443 open to the Internet, and both names pointing at it:

```bash
git clone https://github.com/clavia-auth/clavia.git && cd clavia/deploy/compose
cp env.example .env && cp dashboard.env.example dashboard.env
chmod 600 .env dashboard.env
docker compose run --rm --no-deps php php bin/clavia secrets:generate-key   # into .env
# fill in .env: CLAVIA_ROOT_DOMAIN, the database passwords (the owner's, the application's), mail, the signing backend
docker compose up -d db redis migrate php scheduler caddy
```

What happens next:
- **Certificates:** Caddy obtains them for both hosts from Let's Encrypt, and redirects plain HTTP
  to HTTPS. A tenant's hosts get theirs **on demand**, at the first TLS handshake naming one, and only
  once Clavia confirms some tenant has that host (Caddy asks `/tls/ask` on its internal listener,
  which nothing outside reaches): a name no tenant has gets no certificate, and its handshake fails.
  The first visit to a new tenant's host waits a few seconds for its certificate. Let's Encrypt
  issues at most 50 certificates per registered domain a week: two per tenant, renewed every two
  months.
- **Migrations:** they run before PHP-FPM starts, on every `up`.
- **Static files:** `assets` copies the image's static files where Caddy serves them, so an
  upgrade's are the ones served.
- **The dashboard:** start it once its client is registered (§7): `docker compose up -d dashboard`.

Keep two volumes:
- **`pgdata`:** the database, unless it is managed elsewhere.
- **`caddy-data`:** the certificates and the ACME account. Losing it means new certificates, within
  Let's Encrypt's rate limits.

To keep storage elsewhere, delete the `db` and `redis` services and point the settings at your
servers. The `depends_on` entries on them are optional, so nothing else needs changing.

OpenFGA and its database run only with the `fga` profile (§8): `COMPOSE_PROFILES=fga` in `.env`, or
`--profile fga`. Keep its volume, `openfga-pgdata`, too.

## 6. On Kubernetes

The chart runs:
- **A Deployment** of pods with PHP-FPM and Caddy side by side, Caddy serving plain HTTP behind
  your Ingress.
- **The migrations** as a Job before every install and upgrade.
- **The scheduled commands** as CronJobs.
- **The dashboard.**
- **One Ingress** for both hosts.

PostgreSQL and Redis are yours: a managed service, or an operator. So is OpenFGA, if your APIs use
fine-grained authorization (§8). Create the application's database role first (§3.1).

```bash
kubectl create namespace clavia
kubectl -n clavia create secret generic clavia \
  --from-literal=CLAVIA_SECRET_ENCRYPTION_KEY='…' \
  --from-literal=CLAVIA_DATABASE_URL='postgresql://clavia_app:…@db:5432/clavia?sslmode=require' \
  --from-literal=CLAVIA_REDIS_URL='rediss://:…@redis:6379/0' \
  --from-literal=CLAVIA_SMTP_PASSWORD='…'
# The tables' owner, for the migrate Job alone (§3.1)
kubectl -n clavia create secret generic clavia-migrations \
  --from-literal=CLAVIA_DATABASE_MIGRATION_URL='postgresql://clavia:…@db:5432/clavia?sslmode=require'
helm install clavia deploy/helm/clavia -n clavia \
  --set rootDomain=example.com \
  --set existingSecret=clavia \
  --set migrations.existingSecret=clavia-migrations \
  --set dashboard.enabled=false \
  --set ingress.className=nginx \
  --set ingress.tlsSecretName=clavia-tls \
  --set env.CLAVIA_EMAIL_FROM='Clavia <no-reply@example.com>' \
  --set env.CLAVIA_SMTP_HOST=smtp.example.com
```

- **TLS** is the Ingress's. `ingress.tlsSecretName` names a certificate for both hosts. With
  cert-manager, add its annotation to `ingress.annotations` and give the Secret a name it will
  fill.
- **Tenants' hosts**: an Ingress rule cannot match `auth.{slug}.{domain}` with a wildcard, and Caddy
  behind it issues nothing, so each tenant is listed in `ingress.tenants` (its `slug`, and a
  `tlsSecretName` for a certificate covering its two hosts, such as `*.{slug}.{domain}`) and the
  release upgraded when the tenant is made. Or terminate TLS in front of the Ingress with something
  that issues certificates on demand itself. A host no tenant has reaches Caddy as nothing it serves:
  `404`.
- **The client address** is read from the Ingress's `X-Forwarded-For`, right to left, believed only
  from `caddy.trustedProxies` (`private_ranges` by default). Every per-address limit counts against
  it. `private_ranges` also believes any pod that reaches Caddy directly, so narrow it to your Ingress
  controller's pod CIDRs, or turn on `networkPolicy` (with its `from` naming the controller), which
  lets nothing else reach the server pods.
- **Scaling**: `replicaCount` pods, all equal: sessions are in Redis.
- **Probes**: Caddy is ready when PHP's `/healthz` answers through it, on a port no Service
  exposes.
- **The dashboard**: enable it (`dashboard.enabled=true`, `dashboard.existingSecret`) once its
  client is registered (§7).

Run the shell commands of §7 in a pod:
`kubectl -n clavia exec deploy/clavia -c php -- php bin/clavia …`.

## 7. First start

Once, on a new installation. `$CLAVIA` stands for how you run a command:
- Compose: `docker compose exec php php bin/clavia`
- Kubernetes: `kubectl -n clavia exec deploy/clavia -c php -- php bin/clavia`

1. **Keys**, with the postgres backends: `$CLAVIA keys:generate`, and, for SAML,
   `$CLAVIA saml-keys:generate`.
2. **The Management API**: `$CLAVIA management-api:register`. Run it again after an upgrade that
   adds scopes; the release notes say when.
3. **A bootstrap client**, to make the two registrations below. It prints its secret once:
   ```bash
   $CLAVIA clients:create-m2m Bootstrap
   $CLAVIA clients:grant <client_id> --scope "create:clients create:users"
   TOKEN=$(curl -s https://auth.example.com/oauth2/token -u '<client_id>:<client_secret>' \
     -d grant_type=client_credentials -d audience=https://management.example.com/api/v1/ \
     | jq -r .access_token)
   ```
4. **The dashboard's client**: a confidential, first-party client with the code flow, refresh tokens
   and back-channel logout. The answer carries its `client_id` and `client_secret`, once:
   ```bash
   D=https://management.example.com/dashboard
   curl -s https://management.example.com/api/v1/clients -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -d '{
       "name": "Clavia dashboard", "client_type": "confidential",
       "redirect_uris": ["'$D'/auth/callback"], "post_logout_redirect_uris": ["'$D'/signed-out"],
       "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
       "connections": ["password"],
       "backchannel_logout_uri": "'$D'/auth/backchannel-logout", "backchannel_logout_session_required": true
     }'
   ```
   Put them in the dashboard's settings (`dashboard.env`, or its Secret), with a fresh
   `DASHBOARD_SESSION_SECRET`, and start the dashboard.

   **The dashboard in every tenant.** One dashboard serves each tenant on its own management host
   (`management.{slug}.{domain}/dashboard`), through a client Clavia registers in each tenant, `clavia-dashboard`,
   authenticated by the dashboard's key (`private_key_jwt`), never by a secret per tenant. Once the dashboard you run
   signs in by key, set `CLAVIA_DASHBOARD_JWKS_URI` to where it publishes its public keys
   (`https://management.example.com/dashboard/.well-known/jwks.json`). New tenants then get the client when they are
   made, and `$CLAVIA dashboard:register` gives it to the tenants that exist (again whenever the URL changes; it brings
   each client back to its shape). The system tenant's client above keeps its secret until you move it:
   `$CLAVIA dashboard:register --include-system` registers `clavia-dashboard` there too, by key; point the dashboard's
   `CLAVIA_CLIENT_ID` at it, drop its `CLAVIA_CLIENT_SECRET`, and delete the client it replaces.
5. **The first administrator**: an account, then the role.
   - Create the account with a password:
     ```bash
     curl -s https://management.example.com/api/v1/users -H "Authorization: Bearer $TOKEN" \
       -H 'Content-Type: application/json' \
       -d '{"email": "you@example.com", "password": "…", "email_verified": true}'
     ```
   - Or create it without one, and mail it a link with `POST /api/v1/users/{id}/password-reset`.
     That needs `create:user_tickets` in the grant.
   - Then give it the role: `$CLAVIA roles:create Administrator` (every Management API
     permission), and `$CLAVIA roles:assign Administrator you@example.com`. Among them,
     `read:client_grants` and `update:client_grants` let an administrator see and change which
     machine applications may call your APIs, and which applications may act for people on them, from the
     dashboard. The Management API's own grants stay with `clients:grant`.
6. **Sign in** at `https://management.example.com/dashboard`. The Management API requires a second
   factor when its MFA policy says so; enrol one when asked. Then **delete the Bootstrap client**
   from the dashboard's Applications: a client cannot delete itself.

## 8. Fine-grained authorization

An API can ask Clavia who may do what to its own resources (AuthZEN, at
`https://management.{domain}/access/v1`). The answers come from [OpenFGA](https://openfga.dev),
which runs beside Clavia with a PostgreSQL of its own and is reached by Clavia alone. The feature is
off until `CLAVIA_FGA_URL` names OpenFGA.

**Run OpenFGA.**
- **Compose**: the kit's `fga` profile runs `openfga`, `openfga-db` and `openfga-migrate`, which
  brings OpenFGA's schema up to date before it starts, on every `up`. In `.env`:
  ```bash
  COMPOSE_PROFILES=fga
  CLAVIA_FGA_URL=http://openfga:8080
  CLAVIA_FGA_API_KEY=…            # openssl rand -base64 32
  OPENFGA_POSTGRES_PASSWORD=…     # openssl rand -hex 24: OpenFGA's database, not Clavia's
  ```
  then `docker compose up -d`. No port of OpenFGA is published.
- **Kubernetes**, or OpenFGA run any other way (OpenFGA's own Helm chart, for instance): it must be set
  up as the Compose file sets it up, since Clavia relies on each of these:

  | OpenFGA setting | Value | Why |
  |---|---|---|
  | `OPENFGA_DATASTORE_ENGINE` | `postgres` | A database of its own, never Clavia's; `memory` loses everything on a restart |
  | `OPENFGA_AUTHN_METHOD`, `OPENFGA_AUTHN_PRESHARED_KEYS` | `preshared`, the key in `CLAVIA_FGA_API_KEY` | Nobody but Clavia may read or write the graph |
  | `OPENFGA_CHECK_QUERY_CACHE_ENABLED`, `OPENFGA_CHECK_ITERATOR_CACHE_ENABLED`, `OPENFGA_LIST_OBJECTS_ITERATOR_CACHE_ENABLED` | `false` | Every answer strongly consistent: a relationship taken away is never answered from a cache |
  | `OPENFGA_PLAYGROUND_ENABLED` | `false` | The playground is a development tool |

  Run its `migrate` command before every start of a new version, as its documentation says. Let no
  one but the server pods reach it (a NetworkPolicy on OpenFGA's side). Then set
  `env.CLAVIA_FGA_URL` in the chart's values, and `CLAVIA_FGA_API_KEY` in its Secret.

**Then, once:**
1. `$CLAVIA management-api:register`. With `CLAVIA_FGA_URL` set it registers the **Authorization
   API** (`https://management.{domain}/access`) beside the Management API, and gives the Management
   API `read:relationships`. Give that scope to the roles of administrators who should read an API's
   relationships.
2. Check it: `https://management.{domain}/.well-known/authzen-configuration` answers, and names
   `https://management.{domain}`.
3. Turn it on for an API: in the dashboard (the API's Authorization tab), or
   `PUT /api/v1/resource-servers/{id}/authorization`, naming the API's own machine client among the
   clients speaking for it. Grant that client on the Authorization API:
   ```bash
   $CLAVIA clients:grant <client_id> --audience https://management.example.com/access \
     --scope "evaluate:access search:access write:relationships"
   ```
   The [guide](guides/fine-grained-authorization.md) is for the API's developers.

`fga:sync` (every minute, §1) sends OpenFGA the changes to people and roles. A failure is retried
for as long as it takes, so OpenFGA can be stopped for an upgrade. While it cannot be reached, every
decision is `503`, never a grant.

## 9. Backups

| What | How | Why |
|---|---|---|
| **PostgreSQL** | Point-in-time recovery, or `pg_dump --format=custom` daily at least | Everything durable lives there |
| **`CLAVIA_SECRET_ENCRYPTION_KEY`** | In your secret store, **apart from the database's backups** | Without it the sealed secrets cannot be read; with a backup, it opens them |
| **OpenFGA's PostgreSQL**, with fine-grained authorization | Like Clavia's: `pg_dump --format=custom` daily at least (Compose: `docker compose exec openfga-db pg_dump -U openfga --format=custom openfga > openfga.dump`), or point-in-time recovery | The relationships your APIs wrote are only there |
| Redis | Nothing to back up | Losing it signs everyone out |
| Caddy's data (Compose) | Keep the volume | New certificates otherwise |

A restore is the database and the same encryption key, then the same release, or a later one whose
migrations run over it. Practise it on a copy.

Restore OpenFGA's database from a backup taken at the same time as Clavia's. Clavia's database keeps
which store belongs to which API, and OpenFGA's keeps what is in that store, so the two must come
from the same point. Then run `$CLAVIA fga:resync <api>` for each API that uses it: it rewrites the
role memberships Clavia knows. The relationships an API wrote itself come back only from OpenFGA's
backup.

## 10. Upgrades

1. **Read the release notes** (`CHANGELOG.md`). They say what changes, and what you must do.
2. **Back up the database.** Migrations are forward only: rolling back is restoring that backup.
3. **Change the version**:
   - Compose: `CLAVIA_VERSION` and `CLAVIA_DASHBOARD_VERSION` in `.env`, then
     `docker compose pull && docker compose up -d`.
   - Kubernetes: `helm upgrade` with the release's chart.

   The migrations run before the new version starts.
4. **Do what the notes ask.** The usual steps:
   - `bin/clavia management-api:register` when there are new scopes, then give them to the roles
     that should hold them: `bin/clavia roles:create Administrator` again adds every permission the
     role lacks, and takes none away;
   - a new scheduled command, such as `bin/clavia fga:sync` every minute from 0.6: with Compose,
     take the release's `scheduler.sh`, which your copy of the kit mounts; with Helm, the chart's
     CronJobs come with `helm upgrade`;
   - a change to the proxy in front.
5. **From 0.17, tenants**:
   - `bin/clavia management-api:register`, then `roles:create Administrator` again: the system tenant's
     operators gain `create|read|update|delete:tenants`.
   - The Caddyfile serves the tenants' hosts and asks Clavia before a certificate on demand: with
     Compose, take the release's kit (it mounts `deploy/helm/clavia/files/Caddyfile`); with Helm, it
     comes with `helm upgrade`. A request whose TLS handshake named another host is now `421`.
   - Make a tenant (`bin/clavia tenants:create`), then its DNS records, and, on Kubernetes, its
     `ingress.tenants` entry.
6. **The dashboard in every tenant**, in two steps (§7): deploy a dashboard that signs in by key, set
   `CLAVIA_DASHBOARD_JWKS_URI` and run `bin/clavia dashboard:register`, which serves every tenant but the system
   one; then, when ready, `bin/clavia dashboard:register --include-system` and the dashboard's settings without its
   secret.

## 11. Operating it

- **Logs**: one line per event on stderr, from every container. An unexpected error is logged
  under a 12-character reference, which the client receives in `X-Error-Reference` and nothing
  else.
- **Health**: `GET /healthz` answers `{"status":"ok","version":"…"}` without touching the database
  or Redis.
- **Metrics**, for Prometheus, at `/metrics` on the internal listener: Caddy's port 8081, which
  nothing publishes. It answers only there, and is `404` on both hosts.
  - Compose: a Prometheus on the `clavia` network scrapes `caddy:8081`.
  - Kubernetes: the chart's `<release>-metrics` Service, or its ServiceMonitor
    (`metrics.serviceMonitor.enabled`). Every pod reports the same numbers, kept in Redis, so
    scrape the Service and not every pod.

  | Metric | Labels | What |
  |---|---|---|
  | `clavia_tokens_issued_total` | `grant_type` | Access tokens issued |
  | `clavia_sign_ins_total` | `methods` (`pwd`, `pwd+otp+mfa`…) | Sessions established |
  | `clavia_sign_in_refusals_total` | `reason`, `method` | Sign-ins refused (`wrong_password`, `throttled`…) |
  | `clavia_oauth_errors_total` | `endpoint` (`token`, `authorize`), `error` | OAuth error answers |
  | `clavia_mail_total` | `outcome` (`sent`, `failed`) | Mail handed to the mail server |
  | `clavia_http_request_duration_seconds` | `route`, `method`, `status` | Request latency (a histogram) |
  | `clavia_dpop_proofs_total` | `algorithm` | DPoP proofs accepted (`EdDSA` goes in 1.0.0: this says who still sends it) |
  | `clavia_client_registrations_total` | `access` (`protected`, `open`), `outcome` (`registered`, `refused`, `throttled`, `full`) | Client registrations at `/oauth2/register` |

  Labels are kinds, never an account, a client or an address. A request's samples are written to
  Redis in one round trip once its response is out. `CLAVIA_METRICS_ENABLED=false` measures nothing.
- **The audit trail**: `GET /api/v1/audit-events`, or the dashboard, or stream it to your SIEM with
  webhooks.
- **Open client registration** (`CLAVIA_CLIENT_REGISTRATION=open`): anybody may register a client,
  with no initial access token. Choose it only for software that registers with servers it has never
  seen, such as MCP clients; otherwise `token` lets in only the partners you hand a token. What `open`
  exposes is bounded: such a client is third-party and unvetted, so it reaches no system API and no API
  that does not set `allow_openly_registered_clients`; its sign-in pages show nothing of it and its
  consent screen warns the person; it may not name a back-channel logout URI. Rows are bounded per
  address (`CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS`, an IPv6 /64 as one), in total for
  clients never used (`CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED`, past which open registration is
  `503` and a warning is logged), and in time (`clients:purge-unused`, daily: a day unused, 45 days
  idle). Watch `clavia_client_registrations_total{access="open"}`.
- **Custom domains** (`CLAVIA_CUSTOM_DOMAINS=true`, `CLAVIA_CUSTOM_DOMAIN_TARGET`): a tenant serves its
  sign-in pages on a host of its own (`login.acme.example`) once a DNS `TXT` record proves it controls
  it (the guide, *Custom domains*). The edge must take hosts outside your domain:
  - Caddy reads the same `CLAVIA_CUSTOM_DOMAINS` (`true` or `false`, nothing else), and serves such a
    host with the sign-in host's rules only when it is `true`. At the edge, it gets the domain's
    certificate on demand, once `/tls/ask` says the domain is verified.
  - Behind an Ingress, each custom domain is a rule and a certificate of the Ingress's, as a tenant's
    hosts are, or something in front that issues certificates on demand.
  - `CLAVIA_CUSTOM_DOMAIN_TARGET` is the name operators point their domain's `CNAME` at: your edge's
    own name, outside your domain's tenants' hosts.

  The server resolves the `TXT` record through the resolver it runs with (`/etc/resolv.conf`), when an
  operator asks and daily with `domains:check`. A domain whose record stays missing for seven days is
  switched off (`custom_domain.lapsed` in the tenant's audit trail). Each host is an issuer of its own:
  passkeys belong to the host they were made on, so people make new ones on a custom domain.

## 12. Before you go live

- [ ] Both hosts are served over https, as two origins.
- [ ] `bin/clavia config` shows `CLAVIA_ENV production` and no warning you did not choose.
- [ ] Signing keys are in a KMS, or you accept the postgres backend's warning.
- [ ] `CLAVIA_SECRET_ENCRYPTION_KEY` is kept apart from the database backups, and a restore has
      been practised.
- [ ] The scheduled commands run: `jobs:run`, `webhooks:deliver` and `fga:sync` every minute, `audit:purge`,
      `clients:purge-unused` and `domains:check` daily.
- [ ] The Bootstrap client is deleted, and administrators hold a second factor.
- [ ] Nothing but Caddy (or your Ingress) is reachable from outside: PHP-FPM, PostgreSQL,
      Redis and OpenFGA listen on the private network only.
- [ ] With fine-grained authorization, OpenFGA takes only the preshared key, its caches are off, and
      its database is backed up with Clavia's.
- [ ] On Kubernetes, `caddy.trustedProxies` names only the Ingress controller, or `networkPolicy`
      is on.
- [ ] Optionally, only the dashboard acts for operators on the Management API, so that no other
      first-party application can ask for an operator's token there. Give the dashboard's client a user
      grant, then switch the API (in this order: the switch revokes the tokens of every application
      without one):
      `$CLAVIA clients:grant <dashboard_client_id> --for-people` (every Management API scope), then
      `$CLAVIA apis:user-access https://management.example.com/api/v1/ granted`. Any other application
      that signs operators in to it needs its own user grant first
      ([Getting a token](guides/getting-a-token.md#which-applications-may-act-for-people)).
