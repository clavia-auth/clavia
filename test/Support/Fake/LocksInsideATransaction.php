<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use LogicException;

/**
 * A double's `lockForChange()`: given the transaction manager its test uses, it refuses to lock outside a
 * transaction, as the real adapter refuses (a lock outside one ends with its statement).
 */
trait LocksInsideATransaction
{
    public ?InMemoryTransactionManager $transactions = null;

    /**
     * Run once, just before the next lock: another request that changes the aggregate and commits first, for a test
     * of a change that must not be saved over it.
     *
     * @var (\Closure(): void)|null
     */
    public ?\Closure $beforeLock = null;

    private function assertLockable(string $what): void
    {
        if ($this->transactions !== null && ! $this->transactions->isActive()) {
            throw new LogicException(sprintf('%s can only be locked inside a transaction.', $what));
        }
        $meanwhile = $this->beforeLock;
        $this->beforeLock = null;
        if ($meanwhile !== null) {
            $meanwhile();
        }
    }
}
