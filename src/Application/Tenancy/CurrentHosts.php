<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\TenantHosts;

/**
 * The addresses of the tenant the work in progress belongs to (docs/design/multi-tenancy.md §4): its
 * issuer, its hosts, its WebAuthn origin and relying party id, its system APIs' identifiers.
 *
 * Whatever writes a URL, names an audience or checks an origin asks here **when it needs the value**,
 * never once when it is built: a service is shared by every tenant a worker or the console takes in
 * turn, so an address kept from its construction would be another tenant's. {@see TenantScope} is the
 * one implementation; the interface keeps what a reader may ask to this question alone.
 */
interface CurrentHosts
{
    /**
     * The addresses of the tenant in scope.
     *
     * @throws NoTenantInScope Outside a scope.
     */
    public function hosts(): TenantHosts;
}
