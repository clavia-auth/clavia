<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\RegisterDashboardClientsCommand;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Psr\Container\ContainerInterface;

final class RegisterDashboardClientsCommandFactory
{
    public function __invoke(ContainerInterface $container): RegisterDashboardClientsCommand
    {
        /** @var RegisterDashboardClients $everyTenant */
        $everyTenant = $container->get(RegisterDashboardClients::class);
        /** @var RegisterDashboardClient $register */
        $register = $container->get(RegisterDashboardClient::class);

        return new RegisterDashboardClientsCommand($everyTenant, $register);
    }
}
