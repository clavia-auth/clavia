<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Development\SeedManagementAccess;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Configuration\Settings;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class SeedManagementAccessFactory
{
    public function __invoke(ContainerInterface $container): SeedManagementAccess
    {
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var ResourceServerRepository $resourceServers */
        $resourceServers = $container->get(ResourceServerRepository::class);
        /** @var RegisterManagementApi $registerManagementApi */
        $registerManagementApi = $container->get(RegisterManagementApi::class);
        /** @var PasswordHasher $hasher */
        $hasher = $container->get(PasswordHasher::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var GrantClientAccess $grantClientAccess */
        $grantClientAccess = $container->get(GrantClientAccess::class);
        /** @var EnsureRole $ensureRole */
        $ensureRole = $container->get(EnsureRole::class);
        /** @var AssignRole $assignRole */
        $assignRole = $container->get(AssignRole::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var RegisterAuthorizationApi|null $registerAuthorizationApi */
        $registerAuthorizationApi = $settings->fineGrainedAuthorization()
            ? $container->get(RegisterAuthorizationApi::class)
            : null;

        return new SeedManagementAccess(
            $clients,
            $resourceServers,
            $registerManagementApi,
            $registerAuthorizationApi,
            $hasher,
            $clock,
            $grantClientAccess,
            $ensureRole,
            $assignRole,
            $transactions,
            $settings->isDevelopment(),
        );
    }
}
