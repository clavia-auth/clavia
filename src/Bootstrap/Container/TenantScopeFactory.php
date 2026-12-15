<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Psr\Container\ContainerInterface;

/** One scope per process: a request, a command or a worker's run. */
final class TenantScopeFactory
{
    public function __invoke(ContainerInterface $container): TenantScope
    {
        /** @var InstanceAddresses $instance */
        $instance = $container->get(InstanceAddresses::class);

        return new TenantScope($instance);
    }
}
