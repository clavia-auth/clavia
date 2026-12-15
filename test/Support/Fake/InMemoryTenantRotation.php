<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\TenantRotation;
use Clavia\Domain\Tenancy\TenantId;

final class InMemoryTenantRotation implements TenantRotation
{
    /** @var array<string, TenantId> By worker. */
    private array $starts = [];

    #[\Override]
    public function nextStart(string $worker): ?TenantId
    {
        return $this->starts[$worker] ?? null;
    }

    #[\Override]
    public function startNextAt(string $worker, TenantId $tenant): void
    {
        $this->starts[$worker] = $tenant;
    }
}
