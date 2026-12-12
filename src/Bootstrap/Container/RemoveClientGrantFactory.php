<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\ClientGrants\RemoveClientGrant;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class RemoveClientGrantFactory
{
    public function __invoke(ContainerInterface $container): RemoveClientGrant
    {
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var ResourceServerRepository $resourceServers */
        $resourceServers = $container->get(ResourceServerRepository::class);
        /** @var ClientGrantRepository $grants */
        $grants = $container->get(ClientGrantRepository::class);
        /** @var GrantClientAccess $access */
        $access = $container->get(GrantClientAccess::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);

        return new RemoveClientGrant($clients, $access, $resourceServers, $grants, $clock, $events, $transactions);
    }
}
