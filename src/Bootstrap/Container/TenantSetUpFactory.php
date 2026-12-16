<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Clients\RegisterMachineClient;
use Clavia\Application\Connection\Saml\GenerateServiceProviderKeys;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Management\Users\CreateUser;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\TenantSetUp;
use Clavia\Configuration\Settings;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class TenantSetUpFactory
{
    public function __invoke(ContainerInterface $container): TenantSetUp
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var RegisterAuthorizationApi|null $registerAuthorizationApi */
        $registerAuthorizationApi = $settings->fineGrainedAuthorization()
            ? $container->get(RegisterAuthorizationApi::class)
            : null;
        /** @var ConnectionRepository $connections */
        $connections = $container->get(ConnectionRepository::class);
        /** @var RegisterManagementApi $registerManagementApi */
        $registerManagementApi = $container->get(RegisterManagementApi::class);
        /** @var GenerateSigningKey $signingKey */
        $signingKey = $container->get(GenerateSigningKey::class);
        /** @var GenerateEncryptionKeys $encryptionKeys */
        $encryptionKeys = $container->get(GenerateEncryptionKeys::class);
        /** @var GenerateServiceProviderKeys $samlKeys */
        $samlKeys = $container->get(GenerateServiceProviderKeys::class);
        /** @var RegisterMachineClient $machineClient */
        $machineClient = $container->get(RegisterMachineClient::class);
        /** @var GrantClientAccess $grant */
        $grant = $container->get(GrantClientAccess::class);
        /** @var CreateUser $createUser */
        $createUser = $container->get(CreateUser::class);
        /** @var EnsureRole $ensureRole */
        $ensureRole = $container->get(EnsureRole::class);
        /** @var AssignRole $assignRole */
        $assignRole = $container->get(AssignRole::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RegisterDashboardClient $dashboard */
        $dashboard = $container->get(RegisterDashboardClient::class);

        return new TenantSetUp(
            $connections,
            $registerManagementApi,
            $registerAuthorizationApi,
            $signingKey,
            $encryptionKeys,
            $samlKeys,
            $machineClient,
            $grant,
            $createUser,
            $ensureRole,
            $assignRole,
            $clock,
            $dashboard,
        );
    }
}
