<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Management\NotFound;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use Clavia\Domain\Tenancy\TenantRepository;

/** `GET /api/v1/tenants/{tenant_id}/keys`: which keys a tenant keeps at the provider, read from the system tenant. */
final readonly class ReadTenantKeys
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantKeyReferenceRepository $keys,
        private TenantScope $scope,
    ) {
    }

    /**
     * @throws SystemTenantRequired
     * @throws NotFound
     */
    public function __invoke(TenantId $id): TenantKeyReferences
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
        $this->tenants->find($id) ?? throw NotFound::of('tenant');

        return $this->keys->of($id);
    }
}
