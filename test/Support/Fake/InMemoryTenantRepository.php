<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;

/**
 * The tenants, in memory. Like the migration, it starts with the system tenant alone.
 */
final class InMemoryTenantRepository implements TenantRepository
{
    /** @var list<Tenant> */
    private array $tenants = [];

    #[\Override]
    public function add(Tenant $tenant): void
    {
        foreach ($this->tenants as $existing) {
            if ($tenant->slug !== null && $existing->slug?->equals($tenant->slug) === true) {
                throw new AlreadyExists('A tenant with that slug exists.');
            }
        }
        $this->tenants[] = $tenant;
    }

    #[\Override]
    public function bySlug(TenantSlug $slug): ?Tenant
    {
        foreach ($this->tenants as $tenant) {
            if ($tenant->slug?->equals($slug) === true) {
                return $tenant;
            }
        }

        return null;
    }
}
