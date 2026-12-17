<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Port\DnsTxtRecords;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Clavia\Application\Tenancy\CustomDomains\VerifyCustomDomain;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Psr\Container\ContainerInterface;

final class VerifyCustomDomainFactory
{
    public function __invoke(ContainerInterface $container): VerifyCustomDomain
    {
        /** @var CustomDomainRepository $domains */
        $domains = $container->get(CustomDomainRepository::class);
        /** @var DnsTxtRecords $dns */
        $dns = $container->get(DnsTxtRecords::class);
        /** @var CustomDomainSettings $settings */
        $settings = $container->get(CustomDomainSettings::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);

        return new VerifyCustomDomain($domains, $dns, $settings, $clock, $events, $transactions);
    }
}
