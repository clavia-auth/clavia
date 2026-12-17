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
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;

/**
 * The system tenant's operators changed which keys a tenant keeps at the provider (docs/design/multi-tenancy-
 * organisations.md §5.5). Recorded in the system tenant's trail as `tenant.updated`, naming the usages, never a
 * reference.
 */
final readonly class TenantKeysChanged implements DomainEvent
{
    /** @param list<KeyUsage> $usages */
    public function __construct(public TenantId $tenant, public array $usages)
    {
    }
}
