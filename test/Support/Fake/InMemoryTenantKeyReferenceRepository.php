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

    /** @var array<string, array<string, array{string, string}>> Each tenant's keys: thumbprint and usage, by reference. */
    private array $thumbprints = [];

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
    public function thumbprints(TenantId $tenant): array
    {
        return array_map(static fn (array $key): string => $key[0], $this->thumbprints[$tenant->value] ?? []);
    }

    #[\Override]
    public function replace(TenantId $tenant, KeyUsage $usage, KeyReferences $references, array $thumbprints): void
    {
        if ($this->scope !== null && ! $this->scope->current()->isSystem()) {
            throw new LogicException('Only the system tenant\'s scope writes key references.');
        }
        $kept = array_filter(
            $this->thumbprints[$tenant->value] ?? [],
            static fn (array $key): bool => $key[1] !== $usage->value,
        );
        $taken = [];
        foreach ($this->thumbprints as $holder => $keys) {
            foreach ($holder === $tenant->value ? $kept : $keys as $reference => [$thumbprint]) {
                $taken[] = $reference;
                $taken[] = $thumbprint;
            }
        }
        foreach ($references->all() as $reference) {
            $thumbprint = $thumbprints[$reference] ?? throw new LogicException('A key has a thumbprint.');
            if (in_array($reference, $taken, true) || in_array($thumbprint, $taken, true)) {
                throw new AlreadyExists('A key reference names a key another tenant or usage holds.');
            }
            $taken[] = $reference;
            $taken[] = $thumbprint;
            $kept[$reference] = [$thumbprint, $usage->value];
        }
        $this->thumbprints[$tenant->value] = $kept;
        $this->keys[$tenant->value] = ($this->keys[$tenant->value] ?? TenantKeyReferences::none())
            ->with($usage, $references);
    }
}
