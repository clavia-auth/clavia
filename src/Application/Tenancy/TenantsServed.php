<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

/**
 * What a worker's run across the tenants did: each tenant's result, in the order served, the tenants whose part
 * failed, and how many the budget left for the next run.
 *
 * @template T
 */
final readonly class TenantsServed
{
    /**
     * @param list<T>             $results
     * @param list<TenantFailure> $failures
     * @param non-negative-int    $notReached
     */
    public function __construct(public array $results, public array $failures, public int $notReached)
    {
    }
}
