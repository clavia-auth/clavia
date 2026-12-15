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
use Clavia\Domain\Tenancy\TenantId;
use ReflectionProperty;

/**
 * A double's rows, apart per tenant, as the database keeps them (docs/design/multi-tenancy.md §2, §8):
 * what one tenant wrote, another neither reads, counts, changes, deletes nor collides with.
 *
 * The double names the arrays it keeps (`PARTITIONED`) and calls {@see partition()} first in every public
 * method: the tenant in scope's arrays are swapped in. Given no scope ({@see inScopeOf()}), every row is
 * the system tenant's, which is what a use case tested on its own needs. Given one, outside it the double
 * fails as the database does ({@see \Clavia\Application\Tenancy\NoTenantInScope}).
 */
trait TenantPartitioned
{
    private ?TenantScope $partitionScope = null;

    /** @var array<string, array<string, mixed>> Each tenant's arrays, but the one swapped in. */
    private array $partitions = [];

    private ?string $partitioned = null;

    /** Keep each tenant's rows apart, following this scope. */
    public function inScopeOf(TenantScope $scope): static
    {
        $this->partitionScope = $scope;

        return $this;
    }

    /** Swap in the arrays of the tenant in scope (the system tenant's, given no scope). */
    private function partition(): void
    {
        $tenant = $this->partitionScope?->current()->id->value ?? TenantId::SYSTEM;
        // What the constructor or a test put there before any tenant asked is the system tenant's.
        $from = $this->partitioned ?? TenantId::SYSTEM;
        $this->partitioned = $from;
        if ($tenant === $from) {
            return;
        }

        foreach (self::PARTITIONED as $property) {
            $reflection = new ReflectionProperty($this, $property);
            $this->partitions[$from][$property] = $reflection->getValue($this);
            $reflection->setValue(
                $this,
                array_key_exists($property, $this->partitions[$tenant] ?? [])
                    ? $this->partitions[$tenant][$property]
                    : $reflection->getDefaultValue(),
            );
        }
        $this->partitioned = $tenant;
    }
}
