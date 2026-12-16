#!/usr/bin/env bash
# Checks that the running end-to-end stack answers, from outside and over HTTPS, before a suite is
# pointed at it:
#
#   test/e2e/verify.sh
#
# Discovery names the issuer, which proves Caddy, TLS, PHP-FPM, the database and the seed are all in
# place. With CLAVIA_E2E_DASHBOARD=1 it also checks the dashboard. What each host must and must not serve is the Behat suite's (`composer e2e`), not this
# script's. It trusts the CA `up.sh` leaves in test/e2e/.work for this call only, and needs no
# /etc/hosts entry: curl is told where the name is. CLAVIA_E2E_HTTPS_PORT says where Caddy listens if
# it is not 443.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
port="${CLAVIA_E2E_HTTPS_PORT:-443}"

discovery="$(curl -sS --max-time 10 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "auth.clavia.test:443:127.0.0.1:${port}" \
  https://auth.clavia.test/.well-known/openid-configuration)"

if [[ "${discovery}" =~ \"issuer\":\"https://auth\.clavia\.test\" ]]; then
  echo "ok   discovery names the issuer"
else
  echo "FAIL discovery does not name the issuer: ${discovery:0:200}"
  exit 1
fi

# Fine-grained authorization is on: the AuthZEN metadata exists only while a decision engine is named, and the
# Authorization API was registered by up.sh.
authzen="$(curl -sS --max-time 10 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "management.clavia.test:443:127.0.0.1:${port}" \
  https://management.clavia.test/.well-known/authzen-configuration)"
if [[ "${authzen}" =~ \"policy_decision_point\":\"https://management\.clavia\.test\" ]]; then
  echo "ok   the AuthZEN metadata names the decision point"
else
  echo "FAIL the AuthZEN metadata does not name the decision point: ${authzen:0:200}"
  exit 1
fi
# docs/design/multi-tenancy.md §6.4: a tenant's host is served over TLS with a certificate got on demand; a
# host no tenant has gets none, so its handshake fails; and Caddy's question is answered on no public host.
acme="$(curl -sS --max-time 20 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "auth.acme.clavia.test:443:127.0.0.1:${port}" \
  https://auth.acme.clavia.test/.well-known/openid-configuration)"
if [[ "${acme}" =~ \"issuer\":\"https://auth\.acme\.clavia\.test\" ]]; then
  echo "ok   the tenant acme is served over TLS at its own issuer"
else
  echo "FAIL auth.acme.clavia.test does not serve acme's discovery: ${acme:0:200}"
  exit 1
fi
status=0
curl -sS -o /dev/null --max-time 10 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "auth.nobody.clavia.test:443:127.0.0.1:${port}" \
  https://auth.nobody.clavia.test/.well-known/openid-configuration 2>/dev/null || status=$?
if [[ "${status}" == 35 ]]; then
  echo "ok   a host no tenant has is refused at the TLS handshake"
else
  echo "FAIL auth.nobody.clavia.test was not refused at the handshake (curl exit ${status})"
  exit 1
fi
for host in auth.clavia.test management.clavia.test auth.acme.clavia.test; do
  asked="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "${here}/.work/rootCA.pem" \
    --connect-to "${host}:443:127.0.0.1:${port}" "https://${host}/tls/ask?domain=auth.acme.clavia.test")"
  if [[ "${asked}" != 404 ]]; then
    echo "FAIL https://${host}/tls/ask answers ${asked}: it is the internal listener's alone"
    exit 1
  fi
done
echo "ok   /tls/ask answers on no public host"
# clavia-dashboard#267: with the dashboard in the stack, Caddy forwards /dashboard on acme's management host to it,
# as on the system tenant's: its public signed-out page answers there. (What the dashboard does there is its own
# suite's to test.)
if [[ -n "${CLAVIA_E2E_DASHBOARD:-}" ]]; then
  dashboard="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "${here}/.work/rootCA.pem" \
    --connect-to "management.acme.clavia.test:443:127.0.0.1:${port}" \
    https://management.acme.clavia.test/dashboard/signed-out)"
  if [[ "${dashboard}" == 200 ]]; then
    echo "ok   the dashboard is served on acme's host"
  else
    echo "FAIL https://management.acme.clavia.test/dashboard/signed-out answers ${dashboard}, not 200"
    exit 1
  fi
fi

# #510: the tenant acme has the dashboard's client, on its own management host, authenticated by the dashboard's key.
acme_credentials="$(sed -nE 's/^Created tenant acme at .*; bootstrap client ([^,]+), secret ([^ ]+) .*/\1:\2/p' \
  "${here}/.work/tenants.txt" | tail -1)"
acme_token="$(curl -sS --max-time 10 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "auth.acme.clavia.test:443:127.0.0.1:${port}" -u "${acme_credentials}" \
  -d grant_type=client_credentials -d audience=https://management.acme.clavia.test/api/v1/ \
  https://auth.acme.clavia.test/oauth2/token | sed -nE 's/.*"access_token":"([^"]+)".*/\1/p')"
dashboard_client="$(curl -sS --max-time 10 --cacert "${here}/.work/rootCA.pem" \
  --connect-to "management.acme.clavia.test:443:127.0.0.1:${port}" -H "Authorization: Bearer ${acme_token}" \
  https://management.acme.clavia.test/api/v1/clients/clavia-dashboard)"
if [[ "${dashboard_client}" == *'"token_endpoint_auth_method":"private_key_jwt"'* \
  && "${dashboard_client}" == *'https://management.acme.clavia.test/dashboard/auth/callback'* ]]; then
  echo "ok   the tenant acme has the dashboard's client, on its own host, by key"
else
  echo "FAIL acme's clavia-dashboard: ${dashboard_client:0:200}"
  exit 1
fi

if grep -q '^Authorization API registered as ' "${here}/.work/register.txt" 2>/dev/null; then
  echo "ok   the Authorization API is registered"
else
  echo "FAIL the Authorization API is not registered (test/e2e/.work/register.txt)"
  exit 1
fi

# With the dashboard in the stack: it answers at /dashboard, and a visitor with no session is sent to sign
# in through Clavia, which proves it reached Clavia's discovery over TLS (its settings are read on first use).
if [[ -n "${CLAVIA_E2E_DASHBOARD:-}" ]]; then
  dashboard() {
    curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 20 --cacert "${here}/.work/rootCA.pem" \
      --connect-to "management.clavia.test:443:127.0.0.1:${port}" "https://management.clavia.test/dashboard$1"
  }
  # The first request is the one that reads the settings: allow the server a moment to be up.
  for _ in $(seq 1 30); do
    signed_out="$(dashboard /signed-out || true)"
    [[ "${signed_out}" == 200* ]] && break
    sleep 2
  done
  [[ "${signed_out}" == 200* ]] || { echo "FAIL the dashboard does not answer at /dashboard/signed-out: ${signed_out}"; exit 1; }
  echo "ok   the dashboard answers"

  sign_in="$(dashboard /auth/sign-in)"
  if [[ "${sign_in}" =~ ^303\ https://auth\.clavia\.test/oauth2/authorize\? ]]; then
    echo "ok   the dashboard sends a visitor to sign in through Clavia"
  else
    echo "FAIL /dashboard/auth/sign-in: ${sign_in:0:200}"
    exit 1
  fi
fi

# With the receiver: it answers on the port it is published on.
if [[ -n "${CLAVIA_E2E_RECEIVER:-}" ]]; then
  if curl -sS -o /dev/null --max-time 10 "http://127.0.0.1:${CLAVIA_E2E_RECEIVER_PORT:-8026}/healthz"; then
    echo "ok   the webhook receiver answers"
  else
    echo "FAIL the webhook receiver does not answer"
    exit 1
  fi
fi
