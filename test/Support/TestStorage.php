<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Secondary\Persistence\Migrations\SqlFileMigrator;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Adapter\Secondary\System\SystemClock;
use Clavia\Application\Tenancy\TenantScope;
use Redis;

/**
 * The suite's PostgreSQL and Redis: migrated once per run, wiped between tests.
 *
 * The schema is built by the real migrations in `migrations/`, not by a shortcut, so
 * the suite also proves that the migrations produce the schema the code expects.
 */
final class TestStorage
{
    private static ?Database $database = null;

    private static ?Database $owner = null;

    private static ?TenantScope $scope = null;

    private static ?Redis $redis = null;

    private static bool $migrated = false;

    private function __construct()
    {
    }

    /**
     * One connection for the whole run, on the test database's `public` schema, as the application
     * role: the policies bind it, and it follows {@see self::scope()}, as the application's does.
     */
    public static function database(): Database
    {
        return self::$database ??= Database::application(
            PostgresUrl::parse(TestEnvironment::databaseUrl()),
            self::scope(),
        );
    }

    /**
     * The owner's connection: it migrates, empties the tables and makes scratch schemas. Never what a
     * test checks the application's storage through.
     */
    public static function owner(): Database
    {
        return self::$owner ??= Database::owner(PostgresUrl::parse(TestEnvironment::ownerDatabaseUrl()));
    }

    /**
     * The tenant scope {@see self::database()} follows. The integration and acceptance tests run in its
     * system tenant's scope (`IntegrationTestCase`, `AcceptanceTestCase`), as the console does.
     */
    public static function scope(): TenantScope
    {
        return self::$scope ??= TestTenancy::scope();
    }

    public static function redis(): Redis
    {
        return self::$redis ??= new RedisConnection(TestEnvironment::redisUrl())->client();
    }

    /** Bring the test database to the current schema. Done once; later calls cost nothing. */
    public static function migrate(): void
    {
        if (self::$migrated) {
            return;
        }

        // The application role, which a deployment's operator creates (docs/PRODUCTION.md): a fixed name and
        // password, neither a secret worth having nor anything a test reads.
        $role = TestEnvironment::APPLICATION_ROLE;
        self::owner()->executeScript(sprintf(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%1\$s') THEN "
            . "CREATE ROLE %1\$s LOGIN PASSWORD '%1\$s'; END IF; END $$",
            $role,
        ));
        new SqlFileMigrator(self::owner(), __DIR__ . '/../../migrations', new SystemClock(), $role)->migrate();
        self::$migrated = true;
    }

    /**
     * Empty every table and the Redis database, so each test starts from a known state.
     * The migration history is kept: the schema stays, only its contents go. So is the system
     * tenant, which `0070_tenants.sql` inserts and every deployment has: the other tenants go.
     */
    public static function reset(): void
    {
        self::migrate();

        /** @var list<array{tablename: string}> $tables */
        $tables = self::owner()->fetchAll(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT IN (:history, 'tenants')",
            ['history' => SqlFileMigrator::TABLE],
        );

        if ($tables !== []) {
            $names = array_map(
                static fn (array $table): string => '"' . str_replace('"', '""', $table['tablename']) . '"',
                $tables,
            );
            self::owner()->executeScript('TRUNCATE ' . implode(', ', $names) . ' RESTART IDENTITY CASCADE');
        }
        self::owner()->execute('DELETE FROM tenants WHERE NOT is_system');

        self::seedBuiltInConnections();

        self::redis()->flushDB();
    }

    /**
     * Put back the connections `0019_connections.sql` and `0020_passwordless.sql` seed,
     * which the truncation took: every account belongs to one, and a deployment always has
     * them. Kept in step with those migrations by hand. The system tenant's, named: the owner's
     * connection works for no tenant.
     */
    private static function seedBuiltInConnections(): void
    {
        self::owner()->executeScript(
            'INSERT INTO connections (tenant_id, name, display_name, strategy, is_enabled, is_domain_connection, '
            . 'created_at) SELECT id, c.* FROM tenants, (VALUES '
            . " ('password', 'Username-Password', 'database', true, true, now()),"
            . " ('email', 'Email', 'passwordless', true, false, now()),"
            . " ('google', 'Google', 'social', true, false, now()),"
            . " ('github', 'GitHub', 'social', true, false, now())"
            . ') AS c WHERE is_system',
        );
    }
}
