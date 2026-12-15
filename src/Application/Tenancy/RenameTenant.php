<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\Event\TenantRenamed;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;

/** Give a tenant another display name; its slug, in its hosts and issuer, never changes. */
final readonly class RenameTenant
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantScope $scope,
        private ReadTenants $read,
        private TransactionManager $transactions,
        private DomainEvents $events,
    ) {
    }

    /**
     * @throws SystemTenantRequired
     * @throws NotFound
     * @throws InvalidValue When the name cannot be one.
     */
    public function __invoke(TenantId $id, string $name): DescribedTenant
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
        $name = TenantName::fromString($name);

        return $this->read->describe($this->transactions->transactional(function () use ($id, $name) {
            $tenant = $this->tenants->lockForChange($id) ?? throw NotFound::of('tenant');
            if ($tenant->name->value === $name->value) {
                return $tenant;
            }
            $renamed = $tenant->renamed($name);
            $this->tenants->save($renamed);
            $this->events->dispatch(new TenantRenamed($renamed));

            return $renamed;
        }));
    }
}
