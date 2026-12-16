<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Clients\RegisteredMachineClient;
use Clavia\Application\Clients\RegisterMachineClient;
use Clavia\Application\Connection\Saml\GenerateServiceProviderKeys;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Management\Users\CreateUser;
use Clavia\Application\Management\Users\NewUser;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Connection\ConnectionStrategy;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\Clock;

/**
 * What a new tenant starts with (docs/design/multi-tenancy.md §5.3, step 3), made in its own scope: the
 * built-in connections every deployment has (the default pool, `email`, Google, GitHub, as `0019` and
 * `0020` made the system tenant's), its Management API and, with a decision engine, its Authorization API;
 * its signing key with the next one, its encryption keys and its SAML service provider keys; a bootstrap
 * machine client granted every permission of its Management API, so somebody can call it; the dashboard's client,
 * when `CLAVIA_DASHBOARD_JWKS_URI` names its keys ({@see RegisterDashboardClient}); and, when asked
 * for, an administrator: an account in the default pool without a password, holding an `Administrator` role
 * with every permission of the Management API.
 */
final readonly class TenantSetUp
{
    public const string BOOTSTRAP_CLIENT_NAME = 'Bootstrap client';

    public const string ADMINISTRATOR_ROLE = 'Administrator';

    public function __construct(
        private ConnectionRepository $connections,
        private RegisterManagementApi $registerManagementApi,
        /** Null where the instance names no decision engine: there is then no Authorization API. */
        private ?RegisterAuthorizationApi $registerAuthorizationApi,
        private GenerateSigningKey $generateSigningKey,
        private GenerateEncryptionKeys $generateEncryptionKeys,
        private GenerateServiceProviderKeys $generateServiceProviderKeys,
        private RegisterMachineClient $registerMachineClient,
        private GrantClientAccess $grantClientAccess,
        private CreateUser $createUser,
        private EnsureRole $ensureRole,
        private AssignRole $assignRole,
        private Clock $clock,
        private RegisterDashboardClient $dashboard,
    ) {
    }

    /**
     * Run in the new tenant's scope, inside the transaction that made it.
     *
     * @return array{RegisteredMachineClient, UserId|null} The bootstrap client, and the administrator's account.
     */
    public function __invoke(?string $administrator): array
    {
        $now = $this->clock->now();
        foreach (
            [
                [ConnectionName::defaultPool(), 'Username-Password', ConnectionStrategy::Database, true],
                [ConnectionName::email(), 'Email', ConnectionStrategy::Passwordless, false],
                [ConnectionName::fromString('google'), 'Google', ConnectionStrategy::Social, false],
                [ConnectionName::fromString('github'), 'GitHub', ConnectionStrategy::Social, false],
            ] as [$name, $displayName, $strategy, $isDomain]
        ) {
            $this->connections->add(
                Connection::reconstitute($name, $displayName, $strategy, true, $isDomain, null, $now),
            );
        }

        $api = ($this->registerManagementApi)();
        if ($this->registerAuthorizationApi !== null) {
            ($this->registerAuthorizationApi)();
        }
        ($this->generateSigningKey)();
        ($this->generateEncryptionKeys)();
        ($this->generateServiceProviderKeys)();

        $bootstrap = ($this->registerMachineClient)(self::BOOTSTRAP_CLIENT_NAME);
        ($this->grantClientAccess)($bootstrap->client->id, $api->identifier);
        // The dashboard's client (#510), when the dashboard publishes keys to authenticate it by.
        if ($this->dashboard->isConfigured()) {
            ($this->dashboard)();
        }

        if ($administrator === null) {
            return [$bootstrap, null];
        }
        $account = ($this->createUser)(new NewUser($administrator));
        ($this->ensureRole)(self::ADMINISTRATOR_ROLE, 'Full access to the Clavia Management API.', $api->identifier);
        ($this->assignRole)(self::ADMINISTRATOR_ROLE, $account->user->email);

        return [$bootstrap, $account->user->id];
    }
}
