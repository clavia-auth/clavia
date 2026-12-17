<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\CheckCustomDomainsCommand;
use Clavia\Adapter\Primary\Cli\TenantWorker;
use Clavia\Application\Tenancy\CustomDomains\CheckCustomDomains;
use Psr\Container\ContainerInterface;

final class CheckCustomDomainsCommandFactory
{
    public function __invoke(ContainerInterface $container): CheckCustomDomainsCommand
    {
        /** @var CheckCustomDomains $check */
        $check = $container->get(CheckCustomDomains::class);
        /** @var TenantWorker $tenants */
        $tenants = $container->get(TenantWorker::class);

        return new CheckCustomDomainsCommand($check, $tenants);
    }
}
