<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Redis;

use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Adapter\Secondary\Redis\RedisTenantRotation;
use Clavia\Application\Port\TenantRotation;
use Clavia\Domain\Tenancy\TenantId;
use ClaviaTest\Support\Contract\TenantRotationContract;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;

final class RedisTenantRotationTest extends IntegrationTestCase
{
    use TenantRotationContract;

    public function testAPlaceIsKeptAWeekAndAnUnreadableOneIsNone(): void
    {
        $rotation = $this->rotation();
        $rotation->startNextAt('fga:sync', TenantId::system());

        $ttl = $this->redis()->ttl('worker-rotation:fga:sync');
        self::assertGreaterThan(604000, $ttl);
        $this->redis()->set('worker-rotation:audit:purge', 'not-a-tenant');
        self::assertNull($rotation->nextStart('audit:purge'));
    }

    #[\Override]
    protected function rotation(): TenantRotation
    {
        return new RedisTenantRotation(new RedisConnection(TestEnvironment::redisUrl()));
    }
}
