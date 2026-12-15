<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Port\TenantRotation;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantRepository;
use DateTimeImmutable;
use Throwable;

/**
 * A worker's run over every tenant (docs/design/multi-tenancy.md §5.2, §7 rule 10): each in turn, in its own
 * scope, within one budget for the whole run, handed the run's deadline so its own loop stops there too.
 *
 * The tenants are taken by id, starting where the last run said the next should start: after a run that ran out
 * of time, the first tenant it did not reach; after a complete one, the tenant after the one it started at, so
 * each goes first in turn. A tenant reached past the deadline is not started. A failure in one tenant is kept,
 * by tenant, and the run goes on with the next: whatever went wrong there (an unreachable service, a corrupt row)
 * is no reason to leave the others unserved. Its transaction, if it had one, was rolled back where it failed.
 */
final readonly class EveryTenant
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantScope $scope,
        private TenantRotation $rotation,
        private Clock $clock,
    ) {
    }

    /**
     * @template T
     *
     * @param string                     $worker        The worker's name, which its place in the rotation is kept by.
     * @param positive-int               $budgetSeconds How long the whole run may take.
     * @param callable(DateTimeImmutable): T $work      One tenant's part, in its scope, given the run's deadline.
     *
     * @return TenantsServed<T>
     */
    public function serve(string $worker, int $budgetSeconds, callable $work): TenantsServed
    {
        $deadline = $this->clock->now()->modify(sprintf('+%d seconds', $budgetSeconds));
        $tenants = $this->inTurn($this->tenants->identities(), $worker);

        $results = [];
        $failures = [];
        foreach ($tenants as $index => $tenant) {
            if ($this->clock->now() >= $deadline) {
                $this->rotation->startNextAt($worker, $tenant->id);

                return new TenantsServed($results, $failures, max(0, count($tenants) - $index));
            }
            try {
                $results[] = $this->scope->within($tenant, static fn (): mixed => $work($deadline));
            } catch (Throwable $failure) {
                $failures[] = new TenantFailure($tenant, $failure);
            }
        }
        $next = $tenants[1] ?? $tenants[0] ?? null;
        if ($next !== null) {
            $this->rotation->startNextAt($worker, $next->id);
        }

        return new TenantsServed($results, $failures, 0);
    }

    /**
     * The tenants by id, from the recorded start (or the first after it, should it be gone) round to the one
     * before it.
     *
     * @param list<TenantIdentity> $tenants
     *
     * @return list<TenantIdentity>
     */
    private function inTurn(array $tenants, string $worker): array
    {
        $start = $this->rotation->nextStart($worker);
        if ($start === null) {
            return $tenants;
        }
        $from = 0;
        foreach ($tenants as $index => $tenant) {
            if (strcmp($tenant->id->value, $start->value) >= 0) {
                $from = $index;
                break;
            }
        }

        return [...array_slice($tenants, $from), ...array_slice($tenants, 0, $from)];
    }
}
