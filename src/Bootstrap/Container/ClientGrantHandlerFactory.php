<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\ClientGrantHandler;
use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Application\Management\ClientGrants\RemoveClientGrant;
use Clavia\Application\Management\ClientGrants\SetClientGrant;
use Psr\Container\ContainerInterface;

final class ClientGrantHandlerFactory
{
    public function __invoke(ContainerInterface $container): ClientGrantHandler
    {
        /** @var SetClientGrant $set */
        $set = $container->get(SetClientGrant::class);
        /** @var RemoveClientGrant $remove */
        $remove = $container->get(RemoveClientGrant::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new ClientGrantHandler($set, $remove, $responder);
    }
}
