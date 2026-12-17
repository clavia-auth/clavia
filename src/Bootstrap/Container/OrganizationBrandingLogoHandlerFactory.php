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
use Clavia\Adapter\Primary\Http\Management\OrganizationBrandingLogoHandler;
use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\RemoveOrganizationBrandingLogo;
use Clavia\Application\Management\Branding\SetOrganizationBrandingLogo;
use Psr\Container\ContainerInterface;

final class OrganizationBrandingLogoHandlerFactory
{
    public function __invoke(ContainerInterface $container): OrganizationBrandingLogoHandler
    {
        /** @var ReadBranding $read */
        $read = $container->get(ReadBranding::class);
        /** @var SetOrganizationBrandingLogo $set */
        $set = $container->get(SetOrganizationBrandingLogo::class);
        /** @var RemoveOrganizationBrandingLogo $remove */
        $remove = $container->get(RemoveOrganizationBrandingLogo::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new OrganizationBrandingLogoHandler($read, $set, $remove, $responder);
    }
}
