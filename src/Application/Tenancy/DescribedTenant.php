<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantHosts;

/** A tenant with the addresses it is served at: its hosts and its issuer. */
final readonly class DescribedTenant
{
    public function __construct(public Tenant $tenant, public TenantHosts $hosts)
    {
    }
}
