<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\ListTenantsCommand;
use Clavia\Application\Tenancy\ReadTenants;
use Psr\Container\ContainerInterface;

final class ListTenantsCommandFactory
{
    public function __invoke(ContainerInterface $container): ListTenantsCommand
    {
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);

        return new ListTenantsCommand($read);
    }
}
