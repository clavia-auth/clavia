<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy\Event;

use Clavia\Domain\Shared\DomainEvent;
use Clavia\Domain\Tenancy\Tenant;

/** A tenant was made: its own world of accounts, clients and keys, served at its own hosts. Recorded in the system tenant's trail (docs/design/multi-tenancy.md §4). */
final readonly class TenantCreated implements DomainEvent
{
    public function __construct(public Tenant $tenant)
    {
    }
}
