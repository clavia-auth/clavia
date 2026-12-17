<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Configuration\Settings;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class ResolveTenantFactory
{
    public function __invoke(ContainerInterface $container): ResolveTenant
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var InstanceAddresses $instance */
        $instance = $container->get(InstanceAddresses::class);
        /** @var CustomDomainRepository $customDomains */
        $customDomains = $container->get(CustomDomainRepository::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return new ResolveTenant($tenants, $instance, $customDomains, $settings->customDomains);
    }
}
