# OpenID Foundation conformance

Clavia is run against the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)
(release `v5.1.36`): the **Config OP** plan (`oidcc-config-certification-test-plan`) and the
**Basic OP** plan (`oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`).

## Results (2026-11-27)

What `baseline.json` records, module by module, from the run of the nightly workflow:

| Plan | Modules | Outcome |
|---|---|---|
| Config OP | 1 | Passed |
| Basic OP | 35 | 22 passed, 4 for review, 3 warnings, 4 skipped, 2 failed |

**Both failures are deliberate.**

`oidcc-ensure-request-with-acr-values-succeeds` asks for the levels discovery advertises
(`acr_values_supported`): the multi-factor level and `phr`. The suite signs in as the seeded account,
which holds no second factor, so Clavia does what `docs/design/mfa-policies.md` §5.3 says: it sends the
person to enrol one on the way, a page the suite's scripted browser cannot get through. Clavia never
issues a token claiming less than the request asked without asking the person for more. Until #64
advertised the levels, this module ended in a warning (no `acr` claim).

The other: `oidcc-ensure-request-without-nonce-succeeds-for-code-flow`
sends an authorization request with neither PKCE nor a `nonce`. OAuth 2.1 §7.5.1 allows a
confidential client to omit PKCE only when the OpenID Connect `nonce` binds the code instead;
without either, nothing ties the code to the client's own request, and Clavia refuses it
(`invalid_request`). Certification would need that test passed, which would mean accepting
codes bound to nothing.

**For review** (the suite asks a person to look at a screenshot): `oidcc-prompt-login` and
`oidcc-max-age-1` (the login page is shown a second time), and `oidcc-ensure-registered-redirect-uri`
(an error page, not a redirect, for an unregistered redirect URI).

**Skipped** by the suite because discovery does not advertise them: the `address` and `phone`
scopes (and `oidcc-scope-all`), and unsigned request objects. Clavia reads signed request objects
(`request_parameter_supported: true`, #383) but never `alg: none`, so
`request_object_signing_alg_values_supported` does not list it, and the suite skips
`oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` and
`oidcc-ensure-request-object-with-redirect-uri`, both of which send only unsigned objects. The latter was for
review before (#383): with request objects not advertised at all, it sent one and got an error page.

**Warnings**, none of them a requirement:

| Module | What the suite says | Why |
|---|---|---|
| `oidcc-userinfo-post-body` | The access token in a form body (RFC 6750 §2.2) is not accepted | RFC 6750 says that method SHOULD NOT be used unless the header cannot be; only the `Authorization` header is. |
| `oidcc-scope-profile` | Not every `profile` claim is returned | Clavia keeps `name`, `given_name`, `family_name`, `nickname`, `picture`, `locale`, `updated_at` — not `middle_name`, `preferred_username`, `profile`, `website`, `gender`, `birthdate`, `zoneinfo`. |
| `oidcc-claims-essential` | `name` not returned for an essential `claims` request | The `claims` parameter is not supported (`claims_parameter_supported: false`). |

Two more warnings of the first run (2026-11-21), `oidcc-scope-email` and
`oidcc-ensure-other-scope-order-succeeds`, "`email` in the ID token", are gone since: the ID token
carries `sub` and the protocol claims only, and scope claims come from userinfo (OIDC Core §5.4).

## Against a tenant too

The stack serves a second tenant, `acme` (`seed-dev` makes it), its own OpenID provider at
`https://auth.acme.clavia.test` (docs/design/multi-tenancy.md §8). `run.sh` runs both plans a second time against
it: `provision.py --domain acme.clavia.test --alias clavia-acme` registers the suite's clients there with `acme`'s
bootstrap client (which `test/e2e/up.sh` keeps in `test/e2e/.work/tenants.txt`), and gives `acme`'s administrator,
whom `seed-dev` only invited, the password the suite types (`--set-password`). `compare.py` tells the two apart by
the plan's alias and holds **both to the same baseline**: a tenant is an OpenID provider like the system tenant,
and nothing in the protocol may differ. The system tenant's outcomes are `results.json`, `acme`'s
`results-clavia-acme.json`, and `report.md` has a section for each.

## A key instead of a secret

`run.sh` also runs the suite's comprehensive OIDC plan with its clients proving themselves by key
(`oidcc-test-plan[client_auth_type=private_key_jwt][response_type=code][…]`, #509): `provision.py --auth
private_key_jwt` makes an ES256 key for each of the suite's clients, registers its public half with Clavia and
hands the suite the private one. The suite sends its assertions with the token endpoint's URL as `aud`, which
Clavia accepts as it accepts the issuer. This plan runs other modules than the Basic OP plan, so its outcomes
are held to a baseline of their own, `baseline-clavia-private-key-jwt.json`.

Of its 37 modules, 22 pass, nearly all of them redeeming a code with an assertion, and
`oidcc-ensure-client-assertion-with-iss-aud-succeeds`, the issuer as `aud`, passes too. The rest are the Basic OP
plan's outcomes (the same two deliberate failures, the same warnings, reviews and skips), and two modules a run
cannot complete on its own:
- `oidcc-server-rotate-keys` asks a person to rotate the signing keys while it waits: it fails unattended, as it would
  for any server (`keys:rotate` does it; certification accepts an attestation instead);
- `oidcc-redirect-uri-query-added` expects the error page for a redirect URI with a query the registration lacks,
  a screenshot for review, like `oidcc-ensure-registered-redirect-uri`.

## Nightly, against the baseline

`.github/workflows/conformance.yml` runs both plans every night (and on manual dispatch) against the
end-to-end stack, and compares each module's outcome with `baseline.json`. The baseline holds every
module, the deliberate failure and the modules for review included: a module whose outcome changes, in
either direction, fails the run. A scheduled or dispatched run that fails opens one issue labelled
`conformance`, or comments on the one already open; the suite's HTML export of each plan is in the run's
`conformance` artifact. A module that now does better means the baseline is stale: update it in the
change that improved it (`compare.py --write-baseline`, or by hand).

The same on one machine (Docker, mkcert, Java 17 with Maven, Python 3, and `auth.`, `management.`,
`auth.acme.`, `management.acme.` and `suite.clavia.test` resolving to `127.0.0.1`):

```sh
conformance/run.sh        # the outcomes and the differences are in conformance/.work/report
CLAVIA_E2E_COMPOSE_OVERRIDE=conformance/compose.yaml test/e2e/down.sh
```

`run.sh` builds the suite at the release above, starts the stack of `test/e2e` with the suite beside it
(`compose.yaml`: on the stack's `edge` network, behind a TLS front at `suite.clavia.test:8443`, and with
the production failure limits back), then runs the steps below.

## Running it by hand

The suite needs Java 17, Maven, Docker and Python 3. Everything below runs on one machine.

1. **Clavia**, served over HTTPS at `https://auth.{domain}` and `https://management.{domain}`
   (the `Caddyfile` does this), seeded with `clavia seed-dev`. The suite's browser signs in as
   the seeded user, so give it a profile (`PATCH /api/v1/users/{id}` with `name` and the rest).
2. **The suite**, built and started:

   ```sh
   git clone --depth 1 --branch release-v5.1.36 https://gitlab.com/openid/conformance-suite.git
   cd conformance-suite && mvn -B -DskipTests clean package
   docker network create oidf
   docker run -d --name oidf-mongo --network oidf --network-alias mongodb mongo:6.0.13
   docker run -d --name oidf-server --network oidf -p 8080:8080 \
     --add-host auth.{domain}:host-gateway --add-host suite.{domain}:host-gateway \
     -v "$PWD/target:/server" eclipse-temurin:17 java -jar /server/fapi-test-suite.jar \
     --fintechlabs.base_url=https://suite.{domain}:8443 --fintechlabs.devmode=true \
     --spring.data.mongodb.uri=mongodb://mongodb:27017/test_suite
   ```

   and put HTTPS in front of it at `https://suite.{domain}:8443` — a Caddy site with
   `reverse_proxy 127.0.0.1:8080` and the same certificate as Clavia's.
3. **The clients and the plan configuration**, from the machine client `seed-dev` printed:

   ```sh
   python3 conformance/provision.py --domain {domain} --suite https://suite.{domain}:8443 \
     --m2m-id … --m2m-secret … --email dev@{domain} --password devpassword > plan.json
   ```

   It registers three confidential clients relieved of PKCE (`require_pkce: false`) — the
   suite sends a `nonce` and never PKCE — and fills `oidcc-plan.json.dist`, which also tells the
   suite's browser how to sign in, to allow the consent screen (the suite sends `prompt=consent`
   with `offline_access`, OIDC Core §11, and Clavia asks), and which pages to photograph.
4. **The plans**:

   ```sh
   cd conformance-suite/scripts
   CONFORMANCE_SERVER=https://suite.{domain}:8443/ CONFORMANCE_SERVER_MTLS=https://suite.{domain}:8444/ \
   CONFORMANCE_DEV_MODE=1 python3 run-test-plan.py --no-parallel \
     "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" plan.json \
     oidcc-config-certification-test-plan plan.json
   ```
