<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Adapter\Primary\Http\Management\TenantHandler;
use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\RenameTenant;
use Psr\Container\ContainerInterface;

final class TenantHandlerFactory
{
    public function __invoke(ContainerInterface $container): TenantHandler
    {
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);
        /** @var RenameTenant $rename */
        $rename = $container->get(RenameTenant::class);
        /** @var DeleteTenant $delete */
        $delete = $container->get(DeleteTenant::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new TenantHandler($read, $rename, $delete, $responder);
    }
}
