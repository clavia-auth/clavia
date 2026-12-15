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
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantHosts;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;

/** The tenants, with their hosts and issuers, from the system tenant's scope (docs/design/multi-tenancy.md §6.1). */
final readonly class ReadTenants
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantScope $scope,
        private InstanceAddresses $instance,
    ) {
    }

    /**
     * @param list<TenantId>|null $ids
     *
     * @return Page<DescribedTenant>
     *
     * @throws SystemTenantRequired
     */
    public function page(PageRequest $request, ?array $ids = null): Page
    {
        $this->requireTheSystemTenant();

        return $this->tenants->page($request, $ids)->map($this->describe(...));
    }

    /**
     * @throws SystemTenantRequired
     * @throws NotFound
     */
    public function one(TenantId $id): DescribedTenant
    {
        $this->requireTheSystemTenant();

        return $this->describe($this->tenants->find($id) ?? throw NotFound::of('tenant'));
    }

    /**
     * The tenant a slug names; null when none does, or when it cannot be a slug.
     *
     * @throws SystemTenantRequired
     */
    public function bySlug(string $slug): ?DescribedTenant
    {
        $this->requireTheSystemTenant();
        try {
            $tenant = $this->tenants->bySlug(TenantSlug::fromString($slug));
        } catch (InvalidValue) {
            return null;
        }

        return $tenant === null ? null : $this->describe($tenant);
    }

    public function describe(Tenant $tenant): DescribedTenant
    {
        return new DescribedTenant($tenant, TenantHosts::of($tenant->identity(), $this->instance));
    }

    private function requireTheSystemTenant(): void
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
    }
}
