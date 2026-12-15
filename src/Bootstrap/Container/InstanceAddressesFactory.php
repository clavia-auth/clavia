<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Configuration\Settings;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Psr\Container\ContainerInterface;

/**
 * The instance's root domain and the system tenant's addresses, from the settings that named them
 * before tenants existed (docs/design/multi-tenancy.md §3).
 */
final class InstanceAddressesFactory
{
    public function __invoke(ContainerInterface $container): InstanceAddresses
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return InstanceAddresses::of(
            $settings->rootDomain,
            $settings->issuerUrl,
            $settings->webauthnRpId,
            $settings->managementApiIdentifier,
        );
    }
}
