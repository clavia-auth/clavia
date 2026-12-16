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
use Clavia\Adapter\Primary\Http\Management\OrganizationHandler;
use Clavia\Application\Management\Organizations\DeleteOrganization;
use Clavia\Application\Management\Organizations\ReadOrganizations;
use Clavia\Application\Management\Organizations\UpdateOrganization;
use Psr\Container\ContainerInterface;

final class OrganizationHandlerFactory
{
    public function __invoke(ContainerInterface $container): OrganizationHandler
    {
        /** @var ReadOrganizations $read */
        $read = $container->get(ReadOrganizations::class);
        /** @var UpdateOrganization $update */
        $update = $container->get(UpdateOrganization::class);
        /** @var DeleteOrganization $delete */
        $delete = $container->get(DeleteOrganization::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new OrganizationHandler($read, $update, $delete, $responder);
    }
}
