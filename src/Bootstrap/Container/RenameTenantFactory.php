<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\RenameTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class RenameTenantFactory
{
    public function __invoke(ContainerInterface $container): RenameTenant
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);

        return new RenameTenant($tenants, $scope, $read, $transactions, $events);
    }
}
