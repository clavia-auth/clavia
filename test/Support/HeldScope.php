<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantIdentity;
use Fiber;

/**
 * A tenant's scope held open across a test's set-up, body and tear-down, as a console command's is
 * across its run (docs/design/multi-tenancy.md §5.2).
 *
 * `TenantScope::within()` takes the work as a callable, and PHPUnit offers no hook around a test's
 * set-up and body together. So the scope is entered in a fiber that suspends inside it: the scope
 * keeps its state in the object, so it stays entered until {@see release()} resumes the fiber and
 * `within()` restores what was there before. Requests a test sends enter their own host's tenant
 * from inside it, as the scope allows from the system tenant's.
 */
final class HeldScope
{
    private function __construct(private readonly Fiber $fiber)
    {
    }

    public static function enter(TenantScope $scope, TenantIdentity $tenant): self
    {
        $fiber = new Fiber(static fn (): mixed => $scope->within($tenant, static fn (): mixed => Fiber::suspend()));
        $fiber->start();

        return new self($fiber);
    }

    public function release(): void
    {
        if ($this->fiber->isSuspended()) {
            $this->fiber->resume();
        }
    }
}
