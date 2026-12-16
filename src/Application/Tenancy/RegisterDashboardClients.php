<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantRepository;

/**
 * `dashboard:register` (#510): the dashboard's client in every tenant, each in its own scope.
 *
 * The system tenant's is left as it is unless asked for (`$includeSystem`): it moves from its secret to the
 * dashboard's key once a dashboard that authenticates by key is deployed, the second step of the upgrade
 * (docs/design/multi-tenancy-organisations.md §10, question 5).
 */
final readonly class RegisterDashboardClients
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantScope $scope,
        private RegisterDashboardClient $register,
    ) {
    }

    /**
     * @return list<array{TenantIdentity, bool}> Each tenant served, and whether its client was made now.
     *
     * @throws DashboardClientDeclined Without `CLAVIA_DASHBOARD_JWKS_URI`, before any tenant is touched.
     */
    public function __invoke(bool $includeSystem): array
    {
        if (! $this->register->isConfigured()) {
            throw new DashboardClientDeclined();
        }
        $served = [];
        foreach ($this->tenants->identities() as $tenant) {
            if ($tenant->isSystem() && ! $includeSystem) {
                continue;
            }
            $served[] = [$tenant, $this->scope->within($tenant, fn (): bool => ($this->register)())];
        }

        return $served;
    }
}
