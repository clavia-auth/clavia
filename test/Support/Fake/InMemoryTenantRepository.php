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
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use DateTimeImmutable;

/**
 * The tenants, in memory. Like the migration, it starts with the system tenant alone.
 */
final class InMemoryTenantRepository implements TenantRepository
{
    use LocksInsideATransaction;

    /** @var array<string, Tenant> By id; the system tenant from the start, as `0070_tenants` makes it. */
    private array $tenants = [];

    public function __construct()
    {
        $system = Tenant::restore(
            TenantId::system(),
            null,
            TenantName::fromString('System'),
            new DateTimeImmutable('2026-12-15T00:00:00Z'),
        );
        $this->tenants[$system->id->value] = $system;
    }

    #[\Override]
    public function add(Tenant $tenant): void
    {
        foreach ($this->tenants as $existing) {
            if ($tenant->slug !== null && $existing->slug?->equals($tenant->slug) === true) {
                throw new AlreadyExists('A tenant with that slug exists.');
            }
        }
        $this->tenants[$tenant->id->value] = $tenant;
    }

    #[\Override]
    public function find(TenantId $id): ?Tenant
    {
        return $this->tenants[$id->value] ?? null;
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

    #[\Override]
    public function lockForChange(TenantId $id): ?Tenant
    {
        $this->assertLockable('A tenant');

        return $this->find($id);
    }

    #[\Override]
    public function save(Tenant $tenant): void
    {
        if (isset($this->tenants[$tenant->id->value])) {
            $this->tenants[$tenant->id->value] = $tenant;
        }
    }

    #[\Override]
    public function delete(TenantId $id): void
    {
        if (! $id->isSystem()) {
            unset($this->tenants[$id->value]);
        }
    }

    #[\Override]
    public function identities(): array
    {
        $tenants = array_values($this->tenants);
        usort($tenants, static fn (Tenant $one, Tenant $other): int => strcmp($one->id->value, $other->id->value));

        return array_map(static fn (Tenant $tenant): TenantIdentity => $tenant->identity(), $tenants);
    }

    #[\Override]
    public function page(PageRequest $request, ?array $ids = null): Page
    {
        $among = $ids === null ? null : array_map(static fn (TenantId $id): string => $id->value, $ids);

        return InMemoryPaging::page(
            array_values(array_filter(
                $this->tenants,
                static fn (Tenant $tenant): bool => $among === null || in_array($tenant->id->value, $among, true),
            )),
            $request,
            static fn (Tenant $tenant): array => [(string) $tenant->slug?->value, $tenant->name->value],
            static fn (Tenant $tenant): array => [$tenant->createdAt, $tenant->id->value],
        );
    }
}
