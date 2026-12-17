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
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use LogicException;

/**
 * The keys tenants keep at the providers, in memory, held to
 * {@see \ClaviaTest\Support\Contract\TenantKeyReferenceRepositoryContract}: written from the system tenant's scope
 * alone, read by the tenant they are, a reference one tenant's across the instance.
 */
final class InMemoryTenantKeyReferenceRepository implements TenantKeyReferenceRepository
{
    private ?TenantScope $scope = null;

    /** @var array<string, TenantKeyReferences> By tenant. */
    private array $keys = [];

    /** Refuse what the policies refuse, following this scope; without one, every call is the system tenant's. */
    public function inScopeOf(TenantScope $scope): static
    {
        $this->scope = $scope;

        return $this;
    }

    #[\Override]
    public function of(TenantId $tenant): TenantKeyReferences
    {
        $current = $this->scope?->current();
        if ($current !== null && ! $current->isSystem() && ! $current->id->equals($tenant)) {
            return TenantKeyReferences::none();
        }

        return $this->keys[$tenant->value] ?? TenantKeyReferences::none();
    }

    #[\Override]
    public function replace(TenantId $tenant, KeyUsage $usage, KeyReferences $references): void
    {
        if ($this->scope !== null && ! $this->scope->current()->isSystem()) {
            throw new LogicException('Only the system tenant\'s scope writes key references.');
        }
        foreach ($this->keys as $holder => $keys) {
            if ($holder === $tenant->value) {
                continue;
            }
            if (array_intersect($keys->references(), $references->all()) !== []) {
                throw new AlreadyExists('A key reference names another tenant\'s key.');
            }
        }
        $this->keys[$tenant->value] = ($this->keys[$tenant->value] ?? TenantKeyReferences::none())
            ->with($usage, $references);
    }
}
