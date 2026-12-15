<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Application\Port\TenantRotation;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\TenantId;

/**
 * Where each worker's next run starts, under `worker-rotation:<worker>`: the instance's (`Keys::instanceWide`),
 * kept a week, longer than the daily workers' interval. A value this code cannot read is no start.
 */
final readonly class RedisTenantRotation implements TenantRotation
{
    private const string PREFIX = 'worker-rotation';

    private const int TTL_SECONDS = 604800;

    public function __construct(private RedisConnection $redis)
    {
    }

    #[\Override]
    public function nextStart(string $worker): ?TenantId
    {
        /** @var mixed $stored */
        $stored = $this->redis->client()->get(Keys::instanceWideIdentifier(self::PREFIX, $worker));
        if (! is_string($stored)) {
            return null;
        }
        try {
            return TenantId::fromString($stored);
        } catch (InvalidValue) {
            return null;
        }
    }

    #[\Override]
    public function startNextAt(string $worker, TenantId $tenant): void
    {
        $this->redis->client()->setex(
            Keys::instanceWideIdentifier(self::PREFIX, $worker),
            self::TTL_SECONDS,
            $tenant->value,
        );
    }
}
