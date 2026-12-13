<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\ClientKeySets;
use ClaviaTest\Support\Contract\ClientKeySetsContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryClientKeySets;
use PHPUnit\Framework\TestCase;

/**
 * The double of clients' published key sets, held to the adapter's contract.
 */
final class InMemoryClientKeySetsTest extends TestCase
{
    use ClientKeySetsContract;

    private FrozenClock $clock;
    private InMemoryClientKeySets $keySets;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->keySets = new InMemoryClientKeySets($this->clock);
    }

    #[\Override]
    protected function keySets(): ClientKeySets
    {
        return $this->keySets;
    }

    #[\Override]
    protected function publish(?string $document): void
    {
        $this->keySets->publish(self::URL, $document);
    }

    #[\Override]
    protected function advance(int $seconds): void
    {
        $this->clock->advance($seconds);
    }
}
