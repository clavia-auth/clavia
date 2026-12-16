#!/usr/bin/env python3
# This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
#
# @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
# @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
"""Register the OpenID Foundation conformance suite's clients and write its plan config.

The suite's OIDC plans need three confidential clients — two signing in with
`client_secret_basic`, one with `client_secret_post` — each relieved of PKCE
(`require_pkce: false`), because the suite sends a `nonce` and never PKCE. They are
created through the Management API with a machine client holding `create:clients`;
`clavia seed-dev` prints one.

Standard library only, so it runs next to the suite's own `run-test-plan.py`:

    python3 conformance/provision.py \
        --domain clavia.test \
        --suite https://suite.clavia.test:8443 \
        --m2m-id <id> --m2m-secret <secret> \
        --email dev@clavia.test --password devpassword \
        --ca certs/ca.pem > plan.json
"""

import argparse
import base64
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ALIAS = "clavia"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--domain", required=True, help="CLAVIA_ROOT_DOMAIN of the server under test")
    parser.add_argument("--suite", required=True, help="The suite's base URL, e.g. https://suite.clavia.test:8443")
    parser.add_argument("--m2m-id", required=True, help="A machine client holding create:clients")
    parser.add_argument("--m2m-secret", required=True)
    parser.add_argument("--email", required=True, help="The account the suite's browser signs in as")
    parser.add_argument("--password", required=True)
    parser.add_argument("--ca", help="A CA bundle to trust, for a server with a local certificate")
    parser.add_argument("--profile", action="store_true",
                        help="Give the account a profile first: the suite asks for the profile scope's claims")
    parser.add_argument("--set-password", action="store_true",
                        help="Give the account --password, verified: a tenant's administrator was invited without one")
    parser.add_argument("--alias", default=ALIAS,
                        help="The plan's alias, in the clients' redirect URIs: one per server under test")
    parser.add_argument("--auth", choices=["client_secret_basic", "private_key_jwt"], default="client_secret_basic",
                        help="How the suite's clients authenticate: by secret, or by a key made here (OIDC Core §9)")
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.ca)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    auth = f"https://auth.{args.domain}"
    management = f"https://management.{args.domain}/api/v1/"
    suite = args.suite.rstrip("/")

    token = call(opener, f"{auth}/oauth2/token", {
        "Authorization": "Basic " + base64.b64encode(f"{args.m2m_id}:{args.m2m_secret}".encode()).decode(),
    }, urllib.parse.urlencode({"grant_type": "client_credentials", "audience": management}).encode(),
        "application/x-www-form-urlencoded")["access_token"]

    if args.profile or args.set_password:
        give_profile(opener, management, token, args.email, args.password if args.set_password else None)

    def client(name: str, method: str) -> dict:
        key = ec_key(name) if args.auth == "private_key_jwt" else None
        if key is not None:
            method = "private_key_jwt"
        body = {
            "name": name,
            "client_type": "confidential",
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": [f"{suite}/test/a/{args.alias}/callback"],
            "post_logout_redirect_uris": [f"{suite}/test/a/{args.alias}/post_logout_redirect"],
            "require_pkce": False,
        }
        if key is not None:
            body["jwks"] = {"keys": [{name: value for name, value in key.items() if name != "d"}]}
        created = call(opener, management + "clients", {"Authorization": f"Bearer {token}"}, json.dumps(body).encode(),
                       "application/json")
        if key is not None:
            # The suite signs the client's assertions with the private key; Clavia holds only the public half.
            return {"client_id": created["client_id"], "jwks": {"keys": [key]}}
        return {"client_id": created["client_id"], "client_secret": created["client_secret"]}

    template = (Path(__file__).parent / "oidcc-plan.json.dist").read_text()
    clients = {
        "client": client("OIDF conformance", "client_secret_basic"),
        "client2": client("OIDF conformance (second)", "client_secret_basic"),
        "client_secret_post": client("OIDF conformance (client_secret_post)", "client_secret_post"),
    }
    plan = json.loads(template.replace("{DOMAIN}", args.domain).replace("{EMAIL}", args.email)
                      .replace("{PASSWORD}", args.password))
    plan.update(clients)
    plan["alias"] = args.alias
    if args.alias != ALIAS:
        plan["description"] = f"{plan['description']}, {args.domain}"
    json.dump(plan, sys.stdout, indent=2)
    print()
    return 0


# NIST P-256 (SEC 2 §2.4.2), for a key made with the standard library alone.
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_A = P256_P - 3
P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
          0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def ec_key(name: str) -> dict:
    """An ES256 key pair as one private JWK (RFC 7518 §6.2): d random, (x, y) = d·G."""
    def add(p, q):
        if p is None:
            return q
        if q is None:
            return p
        if p[0] == q[0] and (p[1] + q[1]) % P256_P == 0:
            return None
        if p == q:
            slope = (3 * p[0] * p[0] + P256_A) * pow(2 * p[1], -1, P256_P) % P256_P
        else:
            slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P256_P) % P256_P
        x = (slope * slope - p[0] - q[0]) % P256_P
        return x, (slope * (p[0] - x) - p[1]) % P256_P

    d = secrets.randbelow(P256_N - 1) + 1
    point, addend, k = None, P256_G, d
    while k:
        if k & 1:
            point = add(point, addend)
        addend = add(addend, addend)
        k >>= 1

    def b64(number: int) -> str:
        return base64.urlsafe_b64encode(number.to_bytes(32, "big")).rstrip(b"=").decode()

    kid = "conformance-" + "".join(ch for ch in name.lower() if ch.isalnum())[:24]
    return {"kty": "EC", "crv": "P-256", "x": b64(point[0]), "y": b64(point[1]), "d": b64(d),
            "alg": "ES256", "use": "sig", "kid": kid}


def give_profile(opener, management: str, token: str, email: str, password: str | None) -> None:
    """The account the suite signs in as, with the profile claims Clavia keeps (README, step 1), and, for a
    tenant whose administrator was only invited, the password the suite types, the address verified."""
    headers = {"Authorization": f"Bearer {token}"}
    found = call(opener, management + "users?" + urllib.parse.urlencode({"q": email}), headers, None, None, "GET")
    user = next((item for item in found["items"] if item["email"] == email), None)
    if user is None:
        sys.exit(f"No account {email}: run `clavia seed-dev` first.")
    change = {
        "name": "Ada Lovelace",
        "given_name": "Ada",
        "family_name": "Lovelace",
        "nickname": "ada",
        "locale": "en-GB",
    }
    if password is not None:
        change |= {"password": password, "email_verified": True}
    call(opener, management + "users/" + urllib.parse.quote(user["id"]), headers, json.dumps(change).encode(),
         "application/json", "PATCH")


def call(opener, url: str, headers: dict, body: bytes | None, content_type: str | None,
         method: str = "POST") -> dict:
    extra = {} if content_type is None else {"Content-Type": content_type}
    request = urllib.request.Request(url, data=body, method=method, headers=headers | extra)
    try:
        with opener.open(request) as response:
            return json.load(response)
    except urllib.error.HTTPError as refused:
        sys.exit(f"{url} answered {refused.code}: {refused.read().decode(errors='replace')}")


if __name__ == "__main__":
    sys.exit(main())
