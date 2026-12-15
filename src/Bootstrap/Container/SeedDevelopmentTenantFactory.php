<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Development\SeedDevelopmentTenant;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class SeedDevelopmentTenantFactory
{
    public function __invoke(ContainerInterface $container): SeedDevelopmentTenant
    {
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);
        /** @var CreateTenant $create */
        $create = $container->get(CreateTenant::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return new SeedDevelopmentTenant($read, $create, $settings->isDevelopment());
    }
}
