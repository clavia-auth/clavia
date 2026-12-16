<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Redis;

use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisClientAssertionReplayCache;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Application\Port\ClientAssertionReplayCache;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Contract\ClientAssertionReplayCacheContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;

final class RedisClientAssertionReplayCacheTest extends IntegrationTestCase
{
    use ClientAssertionReplayCacheContract;

    public function testTheSameClientIdInAnotherTenantIsAnotherClient(): void
    {
        $client = ClientId::fromString('reports-backend');
        self::assertTrue($this->assertions()->claim($client, 'jti-1', 60));

        $acme = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(509),
        );
        $inAcme = TestStorage::scope()->within(
            $acme->identity(),
            fn (): bool => $this->assertions()->claim($client, 'jti-1', 60),
        );

        self::assertTrue($inAcme);
    }

    #[\Override]
    protected function assertions(): ClientAssertionReplayCache
    {
        return new RedisClientAssertionReplayCache(
            new RedisConnection(TestEnvironment::redisUrl()),
            new Keys(TestStorage::scope()),
        );
    }
}
