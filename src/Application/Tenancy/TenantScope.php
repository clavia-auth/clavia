<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantHosts;
use Clavia\Domain\Tenancy\TenantIdentity;
use LogicException;

/**
 * The tenant the work in progress belongs to (docs/design/multi-tenancy.md §2, §4).
 *
 * A use case never chooses its tenant: the edge does, from the request's host or the console's
 * `--tenant`, and runs the work inside {@see within()}, as {@see \Clavia\Application\Port\TransactionManager}
 * runs work inside a transaction. Use cases, repositories and stores read the tenant from here.
 *
 * It fails closed: outside a scope, {@see current()} and {@see hosts()} throw. Scopes nest only to
 * the same tenant, or from the system tenant into another (a worker taking each tenant in turn,
 * the system tenant creating one); anything else is a programming error.
 *
 * A plain class with no I/O, so that the secondary adapters which must read it (the database, the
 * Redis keys) depend on the application, as they may, and never on each other.
 */
final class TenantScope implements CurrentHosts
{
    private ?TenantIdentity $tenant = null;

    private ?TenantHosts $hosts = null;

    public function __construct(private readonly InstanceAddresses $instance)
    {
    }

    /**
     * Run the work in the tenant's scope, then restore the scope it was called in, whatever the
     * work throws.
     *
     * @template T
     *
     * @param callable(): T $work
     *
     * @return T
     *
     * @throws LogicException When called inside another tenant's scope than this one or the system's.
     */
    public function within(TenantIdentity $tenant, callable $work): mixed
    {
        $outer = $this->tenant;
        if ($outer !== null && ! $outer->equals($tenant) && ! $outer->isSystem()) {
            throw new LogicException('A tenant\'s work cannot enter another tenant\'s scope.');
        }
        $outerHosts = $this->hosts;

        $this->tenant = $tenant;
        $this->hosts = null;
        try {
            return $work();
        } finally {
            $this->tenant = $outer;
            $this->hosts = $outerHosts;
        }
    }

    /**
     * The tenant in scope.
     *
     * @throws NoTenantInScope Outside a scope.
     */
    public function current(): TenantIdentity
    {
        return $this->tenant ?? throw new NoTenantInScope();
    }

    /** The tenant in scope, or null outside one: for whoever must carry the scope over, never to decide. */
    public function entered(): ?TenantIdentity
    {
        return $this->tenant;
    }

    /**
     * The addresses of the tenant in scope.
     *
     * @throws NoTenantInScope Outside a scope.
     */
    #[\Override]
    public function hosts(): TenantHosts
    {
        return $this->hosts ??= TenantHosts::of($this->current(), $this->instance);
    }

    #[\Override]
    public function hostsFor(?CustomDomainName $domain): TenantHosts
    {
        return CustomDomainName::same($domain, $this->current()->customDomain)
            ? $this->hosts()
            : TenantHosts::of($this->current()->reachedAt($domain), $this->instance);
    }
}
