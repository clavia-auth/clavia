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
use Clavia\Application\Tenancy\TenantScope;
use Psr\Container\ContainerInterface;

final class KeysFactory
{
    public function __invoke(ContainerInterface $container): Keys
    {
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);

        return new Keys($scope);
    }
}
