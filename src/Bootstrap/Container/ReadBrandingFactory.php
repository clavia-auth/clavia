<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Psr\Container\ContainerInterface;

final class ReadBrandingFactory
{
    public function __invoke(ContainerInterface $container): ReadBranding
    {
        /** @var TenantBrandingRepository $tenantBranding */
        $tenantBranding = $container->get(TenantBrandingRepository::class);
        /** @var OrganizationBrandingRepository $organizationBranding */
        $organizationBranding = $container->get(OrganizationBrandingRepository::class);
        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);

        return new ReadBranding($tenantBranding, $organizationBranding, $organizations);
    }
}
