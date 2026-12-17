<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\CustomDomains\AddCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Psr\Container\ContainerInterface;

final class AddCustomDomainFactory
{
    public function __invoke(ContainerInterface $container): AddCustomDomain
    {
        /** @var CustomDomainRepository $domains */
        $domains = $container->get(CustomDomainRepository::class);
        /** @var CustomDomainSettings $settings */
        $settings = $container->get(CustomDomainSettings::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var SecretGenerator $secrets */
        $secrets = $container->get(SecretGenerator::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);

        return new AddCustomDomain($domains, $settings, $scope, $random, $secrets, $clock, $events, $transactions);
    }
}
