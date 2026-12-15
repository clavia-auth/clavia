<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Http\HttpClientKeySets;
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisClientKeyCache;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Log\LoggerInterface;

/**
 * Clients' published key sets read over the shared outbound client (which streams, so the 64 KiB bound holds
 * on the wire), held to the outbound URL policy, and remembered in Redis.
 */
final class ClientKeySetsFactory
{
    public function __invoke(ContainerInterface $container): ClientKeySets
    {
        /** @var ClientInterface $client */
        $client = $container->get(ClientInterface::class);
        /** @var RequestFactoryInterface $requests */
        $requests = $container->get(RequestFactoryInterface::class);
        /** @var OutboundUrlPolicy $outbound */
        $outbound = $container->get(OutboundUrlPolicy::class);
        /** @var RedisConnection $redis */
        $redis = $container->get(RedisConnection::class);
        /** @var Keys $keys */
        $keys = $container->get(Keys::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        $cache = new RedisClientKeyCache($redis, $keys);

        return new HttpClientKeySets($client, $requests, $outbound, $cache, $clock, $logger);
    }
}
