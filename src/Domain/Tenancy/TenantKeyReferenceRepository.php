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
 * The keys tenants keep at the instance's providers ({@see TenantKeyReferences}), in `tenant_key_references`: written
 * from the system tenant's scope alone, since a reference is a setting of the provider account every tenant shares,
 * and read by a tenant for its own keys. A reference names one tenant's key across the instance.
 */
interface TenantKeyReferenceRepository
{
    /** The keys of `$tenant`: the system tenant's scope reads any tenant's, another tenant's its own alone. */
    public function of(TenantId $tenant): TenantKeyReferences;

    /**
     * Replace `$tenant`'s keys of one usage.
     *
     * @throws AlreadyExists When a reference is another tenant's.
     */
    public function replace(TenantId $tenant, KeyUsage $usage, KeyReferences $references): void;
}
