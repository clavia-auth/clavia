<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\ClientAssertionReplayCache;
use ClaviaTest\Support\Contract\ClientAssertionReplayCacheContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryClientAssertionReplayCache;
use PHPUnit\Framework\TestCase;

final class InMemoryClientAssertionReplayCacheTest extends TestCase
{
    use ClientAssertionReplayCacheContract;

    private ?ClientAssertionReplayCache $assertions = null;

    #[\Override]
    protected function assertions(): ClientAssertionReplayCache
    {
        return $this->assertions ??= new InMemoryClientAssertionReplayCache(new FrozenClock());
    }
}
