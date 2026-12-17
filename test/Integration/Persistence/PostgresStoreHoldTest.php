<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Persistence;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresStoreHold;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Application\Port\StoreHeld;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Authorization\StoreId;
use ClaviaTest\Support\Contract\StoreHoldContract;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use LogicException;

final class PostgresStoreHoldTest extends IntegrationTestCase
{
    use StoreHoldContract;

    private ?Database $elsewhere = null;

    public function testAHoldIsWaitedForThenRefused(): void
    {
        $store = StoreId::fromString('01JCCCCCCCCCCCCCCCCCCCCCCC');
        $started = hrtime(true);

        $this->expectException(StoreHeld::class);
        try {
            $this->holdElsewhere()->exclusively(
                $store,
                0,
                fn (): null => $this->hold()->exclusively($store, 1, static fn (): null => null),
            );
        } finally {
            self::assertGreaterThanOrEqual(1_000_000_000, hrtime(true) - $started, 'It waited a second first.');
        }
    }

    public function testAStoreIsNeverHeldInsideATransaction(): void
    {
        TestStorage::database()->beginTransaction();
        try {
            $this->expectException(LogicException::class);
            $store = StoreId::fromString('01JCCCCCCCCCCCCCCCCCCCCCCC');
            $this->hold()->exclusively($store, 0, static fn (): null => null);
        } finally {
            TestStorage::database()->rollBack();
        }
    }

    #[\Override]
    protected function hold(): StoreHold
    {
        return new PostgresStoreHold(TestStorage::database());
    }

    /** Another connection: another process, as far as PostgreSQL can tell. */
    #[\Override]
    protected function holdElsewhere(): StoreHold
    {
        $this->elsewhere ??= Database::application(
            PostgresUrl::parse(TestEnvironment::databaseUrl()),
            TestStorage::scope(),
        );

        return new PostgresStoreHold($this->elsewhere);
    }
}
