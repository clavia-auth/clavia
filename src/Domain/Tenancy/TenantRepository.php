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

    public function bySlug(TenantSlug $slug): ?Tenant;
}
