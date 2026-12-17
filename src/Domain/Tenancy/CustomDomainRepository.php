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
use LogicException;

/**
 * The custom domains ({@see CustomDomain}): each tenant's own, read and written in its scope, but for the
 * one question asked before any scope, which tenant a verified domain serves.
 *
 * A name is unique among a tenant's domains, and among the verified domains of the whole instance: a host
 * names one tenant. That a verified domain is taken is no secret, since DNS publishes it; a pending one
 * says nothing to another tenant.
 */
interface CustomDomainRepository
{
    /** How many domains a tenant may hold, whatever their status. */
    public const int MAX_PER_TENANT = 20;

    /**
     * The tenant's domains, by name.
     *
     * @return list<CustomDomain>
     */
    public function all(): array;

    public function find(CustomDomainId $id): ?CustomDomain;

    /**
     * The domain, its row locked until the transaction ends, so that a change is made from it as it is then.
     *
     * @throws LogicException Outside a transaction.
     */
    public function lockForChange(CustomDomainId $id): ?CustomDomain;

    /**
     * Hold the tenant's set of domains until the transaction ends, so that two additions counting it
     * against {@see self::MAX_PER_TENANT} are counted one after the other.
     *
     * @throws LogicException Outside a transaction.
     */
    public function holdTheSet(): void;

    /**
     * @throws AlreadyExists When the tenant has a domain of that name.
     */
    public function add(CustomDomain $domain): void;

    /**
     * Save a domain's status.
     *
     * @throws AlreadyExists When it is verified and another tenant's domain of that name is.
     */
    public function save(CustomDomain $domain): void;

    public function delete(CustomDomainId $id): void;

    /**
     * The tenant a verified domain serves, or null when none does: asked before any tenant is in scope,
     * of the whole instance, and answering nothing of a domain that is not verified.
     */
    public function tenantServedAt(CustomDomainName $name): ?TenantId;
}
