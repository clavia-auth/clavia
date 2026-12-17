<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Branding\SetOrganizationBrandingLogo;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Psr\Container\ContainerInterface;

final class SetOrganizationBrandingLogoFactory
{
    public function __invoke(ContainerInterface $container): SetOrganizationBrandingLogo
    {
        /** @var OrganizationBrandingRepository $branding */
        $branding = $container->get(OrganizationBrandingRepository::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);

        return new SetOrganizationBrandingLogo($branding, $scope, $events, $transactions);
    }
}
