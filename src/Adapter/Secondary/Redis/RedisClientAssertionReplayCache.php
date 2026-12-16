<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Application\Port\ClientAssertionReplayCache;
use Clavia\Domain\Client\ClientId;

/**
 * The client assertions already spent, under `client-assertion:<tenant>:<digest of client and jti>`: a tenant's,
 * since the same client id is another client in another tenant. `SET NX EX` claims one atomically.
 */
final readonly class RedisClientAssertionReplayCache implements ClientAssertionReplayCache
{
    private const string PREFIX = 'client-assertion';

    public function __construct(private RedisConnection $redis, private Keys $keys)
    {
    }

    #[\Override]
    public function claim(ClientId $client, string $jti, int $ttlSeconds): bool
    {
        // A NUL cannot occur in a client id: the pair is unambiguous.
        $set = $this->redis->client()->set(
            $this->keys->forSecret(self::PREFIX, $client->value . "\0" . $jti),
            '1',
            ['nx', 'ex' => $ttlSeconds],
        );

        return $set === true;
    }
}
