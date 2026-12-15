<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use LogicException;

/**
 * The tenants of this instance ({@see Tenant}).
 *
 * Read before any tenant is in scope, to find which one a host names, so its rows are the only
 * ones no tenant's policy hides (docs/design/multi-tenancy.md §4).
 */
interface TenantRepository
{
    /**
     * @throws AlreadyExists When another tenant has the slug.
     */
    public function add(Tenant $tenant): void;

    public function find(TenantId $id): ?Tenant;

    public function bySlug(TenantSlug $slug): ?Tenant;

    /**
     * The tenant, its row locked until the transaction ends, so that a change is made from it as it is then.
     *
     * @throws LogicException Outside a transaction.
     */
    public function lockForChange(TenantId $id): ?Tenant;

    /** Save a change to a tenant: its name, the one thing that changes. */
    public function save(Tenant $tenant): void;

    /** Delete the tenant, and with it every row of it (each table's key to it cascades). */
    public function delete(TenantId $id): void;

    /**
     * Every tenant, the system tenant included, by id: what the workers take in turn (docs/design/
     * multi-tenancy.md §5.2), in an order that holds from one run to the next.
     *
     * @return list<TenantIdentity>
     */
    public function identities(): array;

    /**
     * Every tenant, newest first, the system tenant included; `q` searches the slug and the name.
     *
     * @param list<TenantId>|null $ids Only these, when given.
     *
     * @return Page<Tenant>
     */
    public function page(PageRequest $request, ?array $ids = null): Page;
}
