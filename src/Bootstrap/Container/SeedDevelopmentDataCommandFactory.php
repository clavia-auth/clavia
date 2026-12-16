<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\SeedDevelopmentDataCommand;
use Clavia\Application\Development\SeedDashboardClient;
use Clavia\Application\Development\SeedDevelopmentData;
use Clavia\Application\Development\SeedDevelopmentTenant;
use Clavia\Application\Development\SeedManagementAccess;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class SeedDevelopmentDataCommandFactory
{
    public function __invoke(ContainerInterface $container): SeedDevelopmentDataCommand
    {
        /** @var SeedDevelopmentData $seed */
        $seed = $container->get(SeedDevelopmentData::class);
        /** @var SeedManagementAccess $seedManagementAccess */
        $seedManagementAccess = $container->get(SeedManagementAccess::class);
        /** @var SeedDashboardClient $seedDashboard */
        $seedDashboard = $container->get(SeedDashboardClient::class);
        /** @var SeedDevelopmentTenant $seedTenant */
        $seedTenant = $container->get(SeedDevelopmentTenant::class);
        /** @var RegisterDashboardClients $dashboards */
        $dashboards = $container->get(RegisterDashboardClients::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        return new SeedDevelopmentDataCommand(
            $seed,
            $seedManagementAccess,
            $seedDashboard,
            $seedTenant,
            $dashboards,
            $settings->rootDomain,
            $tenant,
        );
    }
}
