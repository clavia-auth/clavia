<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Domain\Tenancy\TenantIdentity;
use PHPUnit\Framework\TestCase;
use Redis;

/**
 * Base for tests of one secondary adapter against the real PostgreSQL or Redis.
 *
 * Tests that need tables of their own get a scratch schema: a PostgreSQL schema created
 * for the test and dropped after it, so nothing they create can leak into the
 * application's tables or into another test.
 */
abstract class IntegrationTestCase extends TestCase
{
    private ?string $scratchSchema = null;

    /** @var list<Database> */
    private array $scratchConnections = [];

    #[\Override]
    protected function setUp(): void
    {
        TestStorage::reset();
    }

    /**
     * Each test runs in the system tenant's scope, as a console command does with no `--tenant`
     * (docs/design/multi-tenancy.md §5.2): what it does through {@see TestStorage::database()} is the
     * system tenant's.
     *
     * @param array<mixed> $testArguments
     */
    #[\Override]
    protected function invokeTestMethod(string $methodName, array $testArguments): mixed
    {
        return TestStorage::scope()->within(
            TenantIdentity::system(),
            fn (): mixed => parent::invokeTestMethod($methodName, $testArguments),
        );
    }

    #[\Override]
    protected function tearDown(): void
    {
        foreach ($this->scratchConnections as $connection) {
            if ($connection->inTransaction()) {
                $connection->rollBack();
            }
        }
        $this->scratchConnections = [];

        if ($this->scratchSchema !== null) {
            TestStorage::owner()->executeScript(sprintf('DROP SCHEMA IF EXISTS %s CASCADE', $this->scratchSchema));
            $this->scratchSchema = null;
        }
    }

    protected function redis(): Redis
    {
        return TestStorage::redis();
    }

    /**
     * A new connection whose tables live in this test's scratch schema, as their owner. Call it twice to
     * get two independent sessions looking at the same tables — what a locking test needs.
     */
    protected function scratchConnection(): Database
    {
        if ($this->scratchSchema === null) {
            $this->scratchSchema = 'scratch_' . bin2hex(random_bytes(6));
            TestStorage::owner()->executeScript(sprintf('CREATE SCHEMA %s', $this->scratchSchema));
        }

        // As the owner: a scratch schema's tables are a test's own, made by the test.
        $owner = TestEnvironment::ownerDatabaseUrl();
        $url = $owner . (str_contains($owner, '?') ? '&' : '?')
            . 'options=' . rawurlencode('-c search_path=' . $this->scratchSchema);

        return $this->scratchConnections[] = Database::owner(PostgresUrl::parse($url));
    }
}
