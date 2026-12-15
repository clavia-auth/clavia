<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\DecisionEngineFailed;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Authorization\StoreId;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Tenancy\Event\TenantDeleted;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantRepository;

/**
 * Delete a tenant and everything of it (docs/design/multi-tenancy.md §5.4), from the system tenant's scope.
 *
 * The ids of its OpenFGA stores are read in its scope first. Then one transaction, in the system tenant's:
 * its row deleted, which every row of it follows (each table's key to the tenant cascades), and
 * `TenantDeleted` in the system tenant's trail. Its stores are deleted after the commit, best effort, as an
 * API's are: a store OpenFGA keeps is unreachable once nobody holds its id. Its Redis keys expire, found by
 * nobody once its hosts resolve to no tenant. The system tenant is never deleted.
 */
final readonly class DeleteTenant
{
    public function __construct(
        private TenantRepository $tenants,
        private ResourceServerRepository $resourceServers,
        private DecisionEngine $engine,
        private TenantScope $scope,
        private TransactionManager $transactions,
        private DomainEvents $events,
    ) {
    }

    /**
     * @throws SystemTenantRequired
     * @throws NotFound
     * @throws Conflict For the system tenant.
     */
    public function __invoke(TenantId $id): void
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
        if ($id->isSystem()) {
            throw new Conflict('The system tenant cannot be deleted: it serves the instance and manages the others.');
        }
        $tenant = $this->tenants->find($id) ?? throw NotFound::of('tenant');

        /** @var list<StoreId> $stores */
        $stores = $this->scope->within($tenant->identity(), fn (): array => array_values(array_filter(array_map(
            static fn (ResourceServer $api): ?StoreId => $api->authorization?->store,
            $this->resourceServers->withAuthorization(),
        ))));

        $this->transactions->transactional(function () use ($id): void {
            $tenant = $this->tenants->lockForChange($id) ?? throw NotFound::of('tenant');
            $this->tenants->delete($tenant->id);
            $this->events->dispatch(new TenantDeleted($tenant));
        });

        foreach ($stores as $store) {
            try {
                $this->engine->deleteStore($store);
            } catch (DecisionEngineFailed) {
                // Logged by the adapter, by store id; the store is unreachable now that its tenant is gone.
            }
        }
    }
}
