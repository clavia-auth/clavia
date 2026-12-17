<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Authorization\StoreId;
use Closure;

/**
 * Who brings an API's store into step (docs/design/fine-grained-authorization.md §5.4): one process at a time,
 * whichever server it runs on. Reconciling reads Clavia, then the store, then writes the difference; two at once
 * over one store could each read before the other writes, and one put back a membership the other had just taken
 * away. A hold ends with its work, or with the process that took it.
 */
interface StoreHold
{
    /**
     * Run `$work` holding the store, which no other process holds meanwhile. Held already, the hold is waited for
     * up to `$waitSeconds`, then refused. Never inside a transaction: the hold outlives one, and the engine is
     * called while it is held.
     *
     * @template T
     *
     * @param non-negative-int $waitSeconds
     * @param Closure(): T     $work
     *
     * @return T
     *
     * @throws StoreHeld When another process holds the store past the wait; `$work` has not run.
     */
    public function exclusively(StoreId $store, int $waitSeconds, Closure $work): mixed;
}
