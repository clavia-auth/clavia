<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\TenantId;

/**
 * Custom domains in memory, held to {@see \ClaviaTest\Support\Contract\CustomDomainRepositoryContract}: each
 * tenant's apart, as `TenantPartitioned` keeps a double's rows, but in one array, since one question
 * ({@see tenantServedAt()}) is asked of every tenant's, as the database's function asks it.
 */
final class InMemoryCustomDomainRepository implements CustomDomainRepository
{
    use LocksInsideATransaction;

    private ?TenantScope $scope = null;

    /** @var array<string, array<string, CustomDomain>> By tenant, then by id. */
    private array $domains = [];

    /** Keep each tenant's domains apart, following this scope; without one, every domain is the system tenant's. */
    public function inScopeOf(TenantScope $scope): static
    {
        $this->scope = $scope;

        return $this;
    }

    #[\Override]
    public function all(): array
    {
        $domains = array_values($this->domains[$this->tenant()] ?? []);
        usort($domains, static fn (CustomDomain $a, CustomDomain $b): int => $a->name->value <=> $b->name->value);

        return $domains;
    }

    #[\Override]
    public function find(CustomDomainId $id): ?CustomDomain
    {
        return $this->domains[$this->tenant()][$id->value] ?? null;
    }

    #[\Override]
    public function lockForChange(CustomDomainId $id): ?CustomDomain
    {
        $this->assertLockable('A custom domain');

        return $this->find($id);
    }

    #[\Override]
    public function holdTheSet(): void
    {
        $this->assertLockable('The custom domains');
    }

    #[\Override]
    public function add(CustomDomain $domain): void
    {
        $tenant = $this->tenant();
        foreach ($this->domains[$tenant] ?? [] as $existing) {
            if ($existing->name->equals($domain->name)) {
                throw new AlreadyExists('A custom domain with this name already exists.');
            }
        }
        $this->domains[$tenant][$domain->id->value] = $domain;
    }

    #[\Override]
    public function save(CustomDomain $domain): void
    {
        $tenant = $this->tenant();
        if (! isset($this->domains[$tenant][$domain->id->value])) {
            return;
        }
        if ($domain->serves()) {
            $serving = $this->servingTenant($domain->name);
            if ($serving !== null && $serving !== $tenant) {
                throw new AlreadyExists('This custom domain serves another tenant.');
            }
        }
        $this->domains[$tenant][$domain->id->value] = $domain;
    }

    #[\Override]
    public function delete(CustomDomainId $id): void
    {
        unset($this->domains[$this->tenant()][$id->value]);
    }

    #[\Override]
    public function tenantServedAt(CustomDomainName $name): ?TenantId
    {
        $tenant = $this->servingTenant($name);

        return $tenant === null ? null : TenantId::fromString($tenant);
    }

    private function servingTenant(CustomDomainName $name): ?string
    {
        foreach ($this->domains as $tenant => $domains) {
            foreach ($domains as $domain) {
                if ($domain->serves() && $domain->name->equals($name)) {
                    return $tenant;
                }
            }
        }

        return null;
    }

    private function tenant(): string
    {
        return $this->scope?->current()->id->value ?? TenantId::SYSTEM;
    }
}
