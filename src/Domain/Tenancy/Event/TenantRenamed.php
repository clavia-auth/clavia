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

/** A tenant's display name changed; its slug never does. Recorded in the system tenant's trail (docs/design/multi-tenancy.md §4). */
final readonly class TenantRenamed implements DomainEvent
{
    public function __construct(public Tenant $tenant)
    {
    }
}
