<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use ArrayObject;
use Clavia\Application\Port\StoreHeld;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Authorization\StoreId;
use Closure;

/**
 * Stores held in memory, held to {@see \ClaviaTest\Support\Contract\StoreHoldContract}. {@see self::elsewhere()} is
 * another process: a hold sharing what is held. Nothing waits here: a store held is refused at once.
 */
final readonly class InMemoryStoreHold implements StoreHold
{
    /** @param ArrayObject<string, true> $held By store id. */
    private function __construct(private ArrayObject $held)
    {
    }

    public static function create(): self
    {
        /** @var ArrayObject<string, true> $held */
        $held = new ArrayObject();

        return new self($held);
    }

    /** Another process's hold on the same stores. */
    public function elsewhere(): self
    {
        return new self($this->held);
    }

    #[\Override]
    public function exclusively(StoreId $store, int $waitSeconds, Closure $work): mixed
    {
        $key = $store->value;
        if ($this->held->offsetExists($key)) {
            throw new StoreHeld();
        }
        $this->held->offsetSet($key, true);
        try {
            return $work();
        } finally {
            $this->held->offsetUnset($key);
        }
    }
}
