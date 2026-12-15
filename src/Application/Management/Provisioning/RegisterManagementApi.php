<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Provisioning;

use Clavia\Application\Management\ManagementPermission;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * Register — or bring up to date — the Management API's own registration:
 * `clavia management-api:register`.
 *
 * A bootstrap problem, so a shell operation: the API has to exist before a token for it
 * can be issued. Its permissions are made exactly {@see ManagementPermission}'s, by
 * {@see SystemApiRegistration}, which marks it as a system API.
 */
final readonly class RegisterManagementApi
{
    public const string NAME = 'Clavia Management API';

    private SystemApiRegistration $registration;

    /**
     * @param CurrentHosts $tenant Whose Management API this is: its identifier is `CLAVIA_MANAGEMENT_API_IDENTIFIER`
     *                            for the system tenant (`https://management.{domain}/api/v1/` by default), and
     *                            `https://management.{slug}.{domain}/api/v1/` for every other.
     */
    public function __construct(
        ResourceServerRepository $resourceServers,
        TransactionManager $transactions,
        SecretGenerator $secrets,
        Clock $clock,
        private CurrentHosts $tenant,
        DomainEvents $events,
    ) {
        $this->registration = new SystemApiRegistration($resourceServers, $transactions, $secrets, $clock, $events);
    }

    public function __invoke(): ResourceServer
    {
        $hosts = $this->tenant->hosts();
        // The tenants' lifecycle is the system tenant's to manage: no other tenant's API defines those scopes
        // (docs/design/multi-tenancy.md §6.1), so none of its tokens can ever carry them.
        $permissions = array_values(array_filter(
            ManagementPermission::cases(),
            static fn (ManagementPermission $permission): bool => $hosts->system || ! $permission->isTheSystemTenants(),
        ));

        return $this->registration->register(
            $hosts->managementApi(),
            self::NAME,
            array_map(
                static fn (ManagementPermission $permission): Permission => Permission::of(
                    $permission->value,
                    $permission->description(),
                ),
                $permissions,
            ),
        );
    }
}
