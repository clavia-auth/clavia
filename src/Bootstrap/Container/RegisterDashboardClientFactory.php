<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Clients\KeySetUrlRegistration;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Configuration\Settings;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class RegisterDashboardClientFactory
{
    public function __invoke(ContainerInterface $container): RegisterDashboardClient
    {
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var KeySetUrlRegistration $keySetUrls */
        $keySetUrls = $container->get(KeySetUrlRegistration::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return new RegisterDashboardClient(
            $clients,
            $keySetUrls,
            $tenant,
            $transactions,
            $events,
            $clock,
            $settings->dashboardJwksUri,
        );
    }
}
