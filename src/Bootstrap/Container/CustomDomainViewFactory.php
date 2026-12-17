<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\CustomDomainView;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Psr\Container\ContainerInterface;

final class CustomDomainViewFactory
{
    public function __invoke(ContainerInterface $container): CustomDomainView
    {
        /** @var CurrentHosts $hosts */
        $hosts = $container->get(CurrentHosts::class);
        /** @var CustomDomainSettings $settings */
        $settings = $container->get(CustomDomainSettings::class);

        return new CustomDomainView($hosts, $settings);
    }
}
