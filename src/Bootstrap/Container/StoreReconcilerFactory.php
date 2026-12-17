<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Authorization\Feed\StoreReconciler;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Psr\Container\ContainerInterface;

final class StoreReconcilerFactory
{
    public function __invoke(ContainerInterface $container): StoreReconciler
    {
        /** @var StoreHold $hold */
        $hold = $container->get(StoreHold::class);
        /** @var ResourceServerRepository $resourceServers */
        $resourceServers = $container->get(ResourceServerRepository::class);
        /** @var DecisionEngine $engine */
        $engine = $container->get(DecisionEngine::class);
        /** @var RoleRepository $roles */
        $roles = $container->get(RoleRepository::class);
        /** @var UserRepository $users */
        $users = $container->get(UserRepository::class);
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);

        return new StoreReconciler(
            $hold,
            $resourceServers,
            $engine,
            $roles,
            $users,
            $clients,
            $organizations,
        );
    }
}
