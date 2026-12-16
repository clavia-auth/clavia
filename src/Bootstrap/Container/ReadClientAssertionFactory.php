<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisClientAssertionReplayCache;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Adapter\Secondary\Signing\Jose\JoseClientAssertionVerifier;
use Clavia\Application\OAuth2\ClientAuthentication\ReadClientAssertion;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class ReadClientAssertionFactory
{
    public function __invoke(ContainerInterface $container): ReadClientAssertion
    {
        /** @var ClientKeySets $keySets */
        $keySets = $container->get(ClientKeySets::class);
        /** @var RedisConnection $redis */
        $redis = $container->get(RedisConnection::class);
        /** @var Keys $keys */
        $keys = $container->get(Keys::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        $lifetime = $settings->clientAssertionLifetime;
        assert($lifetime > 0);

        return new ReadClientAssertion(
            new JoseClientAssertionVerifier(),
            $keySets,
            new RedisClientAssertionReplayCache($redis, $keys),
            $tenant,
            $clock,
            $lifetime,
        );
    }
}
