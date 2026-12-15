<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\ResourceServers\ConfigureAuthorization;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Configuration\Settings;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Psr\Container\ContainerInterface;

final class ConfigureAuthorizationFactory
{
    public function __invoke(ContainerInterface $container): ConfigureAuthorization
    {
        /** @var ResourceServerRepository $resourceServers */
        $resourceServers = $container->get(ResourceServerRepository::class);
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var DecisionEngine $engine */
        $engine = $container->get(DecisionEngine::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var TenantScope $tenants */
        $tenants = $container->get(TenantScope::class);

        return new ConfigureAuthorization(
            $resourceServers,
            $clients,
            $engine,
            $transactions,
            $events,
            $settings->fineGrainedAuthorization(),
            $tenants,
        );
    }
}
