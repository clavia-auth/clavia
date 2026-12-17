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
use Clavia\Adapter\Primary\Http\Management\TenantBrandingCssHandler;
use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\RemoveCustomCss;
use Clavia\Application\Management\Branding\SetCustomCss;
use Psr\Container\ContainerInterface;

final class TenantBrandingCssHandlerFactory
{
    public function __invoke(ContainerInterface $container): TenantBrandingCssHandler
    {
        /** @var ReadBranding $read */
        $read = $container->get(ReadBranding::class);
        /** @var SetCustomCss $set */
        $set = $container->get(SetCustomCss::class);
        /** @var RemoveCustomCss $remove */
        $remove = $container->get(RemoveCustomCss::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new TenantBrandingCssHandler($read, $set, $remove, $responder);
    }
}
