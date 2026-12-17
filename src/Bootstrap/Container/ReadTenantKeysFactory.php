<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\ReadTenantKeys;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class ReadTenantKeysFactory
{
    public function __invoke(ContainerInterface $container): ReadTenantKeys
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantKeyReferenceRepository $keys */
        $keys = $container->get(TenantKeyReferenceRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);

        return new ReadTenantKeys($tenants, $keys, $scope);
    }
}
