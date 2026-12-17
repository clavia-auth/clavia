<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class CustomDomainSettingsFactory
{
    public function __invoke(ContainerInterface $container): CustomDomainSettings
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return new CustomDomainSettings(
            $settings->customDomains,
            $settings->customDomainTarget,
            $settings->rootDomain,
        );
    }
}
