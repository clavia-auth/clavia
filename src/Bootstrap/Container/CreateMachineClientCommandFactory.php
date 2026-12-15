<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\CreateMachineClientCommand;
use Clavia\Application\Clients\RegisterMachineClient;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class CreateMachineClientCommandFactory
{
    public function __invoke(ContainerInterface $container): CreateMachineClientCommand
    {
        /** @var RegisterMachineClient $register */
        $register = $container->get(RegisterMachineClient::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        return new CreateMachineClientCommand($register, $tenant);
    }
}
