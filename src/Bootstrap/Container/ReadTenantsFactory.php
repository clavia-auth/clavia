<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class ReadTenantsFactory
{
    public function __invoke(ContainerInterface $container): ReadTenants
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var InstanceAddresses $instance */
        $instance = $container->get(InstanceAddresses::class);

        return new ReadTenants($tenants, $scope, $instance);
    }
}
