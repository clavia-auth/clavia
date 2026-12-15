<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Tenancy\TenantId;

/**
 * Where each worker's next run starts among the tenants (docs/design/multi-tenancy.md §5.2), so the tenants a
 * run that runs out of time leaves out are not always the same ones. The instance's, not a tenant's. Losing it
 * costs nothing but fairness: the next run starts at the first tenant.
 */
interface TenantRotation
{
    /** The tenant the worker's next run starts at; null when none is recorded. */
    public function nextStart(string $worker): ?TenantId;

    public function startNextAt(string $worker, TenantId $tenant): void;
}
