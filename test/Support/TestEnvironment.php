<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use LogicException;

/**
 * The configuration every test that boots the application or touches storage runs with.
 *
 * Never the machine's `.env`: the suite must not inherit a developer's database, Redis,
 * KMS key or domain. Storage is the throwaway `db-test` PostgreSQL and database 1 of
 * Redis — both are wiped between tests, and doing that to a development database or to
 * Redis database 0 would destroy someone's data and sign them out mid-session.
 *
 * Where those services are is the only thing the environment may change:
 * `CLAVIA_TEST_DATABASE_URL` and `CLAVIA_TEST_REDIS_URL` (set by docker-compose.yml for
 * the `php` container and by the CI workflow), and `CLAVIA_TEST_FGA_URL` with
 * `CLAVIA_TEST_FGA_API_KEY` for an OpenFGA to run the decision engine contract against.
 */
final class TestEnvironment
{
    /**
     * A reserved TLD (RFC 2606), so the suite never depends on a real domain — and never
     * issues a redirect anywhere real.
     */
    public const string ROOT_DOMAIN = 'clavia.test';

    /**
     * base64 of the bytes 0x00…0x1f. Constant on purpose: nothing the suite encrypts is
     * a secret worth generating, and a developer's real key must not be used.
     */
    public const string SECRET_ENCRYPTION_KEY = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';

    private const string DEFAULT_DATABASE_URL = 'postgresql://clavia:clavia@localhost:5434/clavia_test';

    /**
     * The role the suite's application connects as, which {@see TestStorage::migrate()} creates with the
     * owner's connection: one the policies bind (docs/design/multi-tenancy.md §3), as in production. Its
     * own name, so that it never meets a development role on a shared server.
     */
    public const string APPLICATION_ROLE = 'clavia_test_app';

    private const string DEFAULT_REDIS_URL = 'redis://localhost:6379/1';

    private function __construct()
    {
    }

    /**
     * The `CLAVIA_*` variables the application is built from under test.
     *
     * @return array<string, string>
     */
    public static function variables(): array
    {
        return [
            'CLAVIA_ENV' => 'development',
            'CLAVIA_ROOT_DOMAIN' => self::ROOT_DOMAIN,
            'CLAVIA_DATABASE_URL' => self::databaseUrl(),
            'CLAVIA_DATABASE_MIGRATION_URL' => self::ownerDatabaseUrl(),
            'CLAVIA_REDIS_URL' => self::redisUrl(),
            'CLAVIA_SECRET_ENCRYPTION_KEY' => self::SECRET_ENCRYPTION_KEY,
            // The suite exercises the postgres backend; a developer's KMS configuration
            // must not leak in and start signing test tokens against a real provider.
            'CLAVIA_SIGNING_BACKEND' => 'postgres',
        ];
    }

    /**
     * The test database as the application role ({@see self::APPLICATION_ROLE}): the owner's URL with
     * another user.
     *
     * @throws LogicException When the URL does not name a database that is safe to wipe.
     */
    public static function databaseUrl(): string
    {
        $owner = self::ownerDatabaseUrl();
        $role = rawurlencode(self::APPLICATION_ROLE);

        return (string) preg_replace('#^(postgres(?:ql)?://)[^@/]*@#', '$1' . $role . ':' . $role . '@', $owner, 1);
    }

    /**
     * The test database as its owner (`CLAVIA_TEST_DATABASE_URL`): what migrates it, empties it, and
     * creates the application role.
     *
     * @throws LogicException When the URL does not name a database that is safe to wipe.
     */
    public static function ownerDatabaseUrl(): string
    {
        $url = self::fromEnvironment('CLAVIA_TEST_DATABASE_URL') ?? self::DEFAULT_DATABASE_URL;

        $database = (string) parse_url($url, PHP_URL_PATH);
        if (! str_ends_with($database, '_test')) {
            throw new LogicException(sprintf(
                'Refusing to run tests against the database "%s": the suite truncates every table, so the '
                . 'database name must end in "_test".',
                ltrim($database, '/'),
            ));
        }

        return $url;
    }

    /**
     * @throws LogicException When the URL names Redis database 0.
     */
    public static function redisUrl(): string
    {
        $url = self::fromEnvironment('CLAVIA_TEST_REDIS_URL') ?? self::DEFAULT_REDIS_URL;

        $database = ltrim((string) parse_url($url, PHP_URL_PATH), '/');
        if ($database === '' || $database === '0') {
            throw new LogicException(
                'Refusing to run tests against Redis database 0: the suite flushes its database between '
                . 'tests. Use another one, e.g. redis://localhost:6379/1.',
            );
        }

        return $url;
    }

    /**
     * Where the OpenFGA the integration suite runs the decision engine contract against is, or
     * null when there is none: the run is then skipped. Nothing is wiped there; each test makes
     * its own stores and deletes them.
     */
    public static function fgaUrl(): ?string
    {
        return self::fromEnvironment('CLAVIA_TEST_FGA_URL');
    }

    /** The preshared key that OpenFGA was started with. */
    public static function fgaApiKey(): string
    {
        return self::fromEnvironment('CLAVIA_TEST_FGA_API_KEY') ?? '';
    }

    private static function fromEnvironment(string $name): ?string
    {
        $value = getenv($name);

        return $value === false || $value === '' ? null : $value;
    }
}
