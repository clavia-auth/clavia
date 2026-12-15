<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Scim\ScimCatalogueHandler;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Clavia\Adapter\Primary\Http\Scim\ScimResponder;
use Psr\Container\ContainerInterface;

final class ScimCatalogueHandlerFactory
{
    public function __invoke(ContainerInterface $container): ScimCatalogueHandler
    {
        /** @var ScimResponder $responder */
        $responder = $container->get(ScimResponder::class);

        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        return new ScimCatalogueHandler($responder, $tenant);
    }
}
