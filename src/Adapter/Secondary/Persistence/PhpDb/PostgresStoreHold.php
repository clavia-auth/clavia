<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Application\Port\StoreHeld;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Authorization\StoreId;
use Closure;
use LogicException;

/**
 * A store held by a PostgreSQL advisory lock of the session, on a key of the store's own: the holds' name and the
 * store's id, two keys of one lock. Every server of the instance shares the database, so the hold is the instance's;
 * a store's id is the engine's, unique across tenants, so no tenant's hold reaches another's store.
 *
 * A lock of the session, not of a transaction: the engine is called while it is held, and no transaction stays
 * open over a call to another server. It is let go when the work ends, however it ends, and PostgreSQL lets it go
 * when the connection closes, so a process that dies holds nothing.
 */
final readonly class PostgresStoreHold implements StoreHold
{
    /** How long to wait between two tries while the store is held. */
    private const int RETRY_MICROSECONDS = 100_000;

    private const string KEYS = "hashtext('clavia.fga_store'), hashtext(CAST(:store AS text))";

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function exclusively(StoreId $store, int $waitSeconds, Closure $work): mixed
    {
        if ($this->database->inTransaction()) {
            // A failed statement inside would leave the transaction unable to let the lock go.
            throw new LogicException('A store is never held inside a transaction.');
        }
        $deadline = (int) hrtime(true) + $waitSeconds * 1_000_000_000;
        while (! $this->take($store)) {
            if ((int) hrtime(true) >= $deadline) {
                throw new StoreHeld();
            }
            usleep(self::RETRY_MICROSECONDS);
        }

        try {
            return $work();
        } finally {
            $this->database->fetchValue('SELECT pg_advisory_unlock(' . self::KEYS . ')', ['store' => $store->value]);
        }
    }

    private function take(StoreId $store): bool
    {
        return $this->database->fetchValue(
            'SELECT pg_try_advisory_lock(' . self::KEYS . ')',
            ['store' => $store->value],
        ) === true;
    }
}
