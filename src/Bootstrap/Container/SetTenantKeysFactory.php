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
use Clavia\Application\Port\KeyReferenceCheck;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\ProviderKeySettings;
use Clavia\Application\Tenancy\SetTenantKeys;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantRepository;
use Psr\Container\ContainerInterface;

final class SetTenantKeysFactory
{
    public function __invoke(ContainerInterface $container): SetTenantKeys
    {
        /** @var TenantRepository $tenants */
        $tenants = $container->get(TenantRepository::class);
        /** @var TenantKeyReferenceRepository $keys */
        $keys = $container->get(TenantKeyReferenceRepository::class);
        /** @var KeyReferenceCheck $check */
        $check = $container->get(KeyReferenceCheck::class);
        /** @var ProviderKeySettings $settings */
        $settings = $container->get(ProviderKeySettings::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);

        return new SetTenantKeys($tenants, $keys, $check, $settings, $scope, $transactions, $events);
    }
}
