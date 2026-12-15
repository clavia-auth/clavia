<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Clients\RegisteredMachineClient;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantHosts;

/**
 * A tenant just made, with its bootstrap client's secret, returned this once and stored only as its hash.
 */
final readonly class CreatedTenant
{
    /** @param Invitation|null $invitation Null when no administrator was asked for. */
    public function __construct(
        public Tenant $tenant,
        public TenantHosts $hosts,
        public RegisteredMachineClient $bootstrapClient,
        public ?Invitation $invitation,
    ) {
    }
}
