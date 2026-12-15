<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\DeleteTenantCommand;
use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Psr\Container\ContainerInterface;

final class DeleteTenantCommandFactory
{
    public function __invoke(ContainerInterface $container): DeleteTenantCommand
    {
        /** @var DeleteTenant $delete */
        $delete = $container->get(DeleteTenant::class);
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);

        return new DeleteTenantCommand($delete, $read);
    }
}
