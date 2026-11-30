# Development shortcuts. The application and its tooling run in the `php` container,
# so nothing but Docker is needed on the host. Start with:
#
#   cp .env.example .env    # set CLAVIA_ROOT_DOMAIN
#   ./setup-ssl.sh          # mkcert certificate for *.{CLAVIA_ROOT_DOMAIN}
#   make up install key migrate seed

PHP := docker compose exec php

.PHONY: up down key install config migrate db-status reset seed authorize-url check test lint analyse arch shell e2e-up e2e-verify e2e-down

# Caddy, PHP-FPM, PostgreSQL (dev + test) and Redis.
up:
	docker compose up -d --build

down:
	docker compose down

# Put a fresh CLAVIA_SECRET_ENCRYPTION_KEY in .env, unless it already holds one: the key seals the
# signing keys and the TOTP seeds, so replacing it would make them unreadable. Needs `make up install`; the
# application reads .env itself, so nothing restarts.
key:
	@grep -qE '^CLAVIA_SECRET_ENCRYPTION_KEY=.' .env 2>/dev/null && { echo 'CLAVIA_SECRET_ENCRYPTION_KEY is already set in .env.'; exit 0; }; \
	line=$$($(PHP) bin/clavia secrets:generate-key) && [ -n "$$line" ] || { echo 'Could not generate a key.' >&2; exit 1; }; \
	if grep -q '^CLAVIA_SECRET_ENCRYPTION_KEY=' .env; then \
		awk -v line="$$line" '/^CLAVIA_SECRET_ENCRYPTION_KEY=/ { print line; next } { print }' .env > .env.tmp && mv .env.tmp .env; \
	else \
		printf '%s\n' "$$line" >> .env; \
	fi; \
	echo 'CLAVIA_SECRET_ENCRYPTION_KEY written to .env.'

install:
	$(PHP) composer install

# Print every CLAVIA_* setting as the server sees it.
config:
	$(PHP) bin/clavia config

# Apply the pending migrations of migrations/ to the development database.
migrate:
	$(PHP) bin/clavia db:migrate

# List the migrations and whether each is applied.
db-status:
	$(PHP) bin/clavia db:status

# Start over with empty storage: drops the volumes of PostgreSQL, Redis and OpenFGA's
# PostgreSQL (and Caddy's state), starts everything again, migrates and seeds. Asks first;
# `make reset FORCE=1` does not.
reset:
	@[ "$(FORCE)" = 1 ] || { printf 'Delete every development database, Redis and OpenFGA included? [y/N] '; \
		read answer; [ "$$answer" = y ] || [ "$$answer" = Y ] || { echo 'Nothing deleted.'; exit 1; }; }
	docker compose down --volumes
	docker compose up -d --build
	$(PHP) bin/clavia db:migrate
	$(PHP) bin/clavia seed-dev

# Development data: a user, clients, the Management API, a signing key and the dashboard
# client. Safe to run again; refuses outside CLAVIA_ENVIRONMENT=development.
seed:
	$(PHP) bin/clavia seed-dev

# An authorization URL with a fresh PKCE pair, and the curl command that redeems the code.
authorize-url:
	$(PHP) bin/clavia authorize-url

# Everything a change must pass: coding standard, static analysis, the hexagonal
# dependency rules, the test suite.
check:
	$(PHP) composer check

test:
	$(PHP) composer test

lint:
	$(PHP) composer cs-check

analyse:
	$(PHP) composer static-analysis

arch:
	$(PHP) composer arch

shell:
	$(PHP) sh

# Clavia as it is deployed, for the end-to-end suites (test/e2e, docs/design/end-to-end-scenarios.md):
# the production topology on ports 80 and 443 of 127.0.0.1, so stop `make up` first. Needs mkcert.
e2e-up:
	test/e2e/up.sh

e2e-verify:
	test/e2e/verify.sh

e2e-down:
	test/e2e/down.sh
