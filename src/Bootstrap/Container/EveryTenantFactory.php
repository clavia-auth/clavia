<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Port\TenantRotation;
use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class EveryTenantFactory
{
    public function __invoke(ContainerInterface $container): EveryTenant
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var TenantRotation $rotation */
        $rotation = $container->get(TenantRotation::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        return new EveryTenant($tenants, $scope, $rotation, $clock);
    }
}
