<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\ClientGrants\SetClientGrant;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Psr\Container\ContainerInterface;

final class SetClientGrantFactory
{
    public function __invoke(ContainerInterface $container): SetClientGrant
    {
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var ResourceServerRepository $resourceServers */
        $resourceServers = $container->get(ResourceServerRepository::class);
        /** @var GrantClientAccess $grant */
        $grant = $container->get(GrantClientAccess::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);

        return new SetClientGrant($clients, $resourceServers, $grant, $transactions);
    }
}
