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
use Clavia\Adapter\Primary\Http\Management\TenantBrandingLogoHandler;
use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\RemoveBrandingLogo;
use Clavia\Application\Management\Branding\SetBrandingLogo;
use Psr\Container\ContainerInterface;

final class TenantBrandingLogoHandlerFactory
{
    public function __invoke(ContainerInterface $container): TenantBrandingLogoHandler
    {
        /** @var ReadBranding $read */
        $read = $container->get(ReadBranding::class);
        /** @var SetBrandingLogo $set */
        $set = $container->get(SetBrandingLogo::class);
        /** @var RemoveBrandingLogo $remove */
        $remove = $container->get(RemoveBrandingLogo::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new TenantBrandingLogoHandler($read, $set, $remove, $responder);
    }
}
