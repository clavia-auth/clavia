<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Management\Users\SendPasswordLink;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Application\Tenancy\TenantSetUp;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class CreateTenantFactory
{
    public function __invoke(ContainerInterface $container): CreateTenant
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var TenantSetUp $setUp */
        $setUp = $container->get(TenantSetUp::class);
        /** @var ReadTenants $read */
        $read = $container->get(ReadTenants::class);
        /** @var SendPasswordLink $invite */
        $invite = $container->get(SendPasswordLink::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var AuditContext $audit */
        $audit = $container->get(AuditContext::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);

        return new CreateTenant(
            $tenants,
            $scope,
            $setUp,
            $read,
            $invite,
            $transactions,
            $events,
            $audit,
            $clock,
            $random,
        );
    }
}
