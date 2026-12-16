<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\ClientAssertionReplayCache;
use Clavia\Domain\Client\ClientId;
use PHPUnit\Framework\Attributes\Test;

/** RFC 7523 §3 rule 7: a `jti` counts once per client. */
trait ClientAssertionReplayCacheContract
{
    abstract protected function assertions(): ClientAssertionReplayCache;

    #[Test]
    public function anAssertionCountsOncePerClient(): void
    {
        $client = ClientId::fromString('reports-backend');
        $other = ClientId::fromString('reports-worker');

        self::assertTrue($this->assertions()->claim($client, 'jti-1', 60));
        self::assertFalse($this->assertions()->claim($client, 'jti-1', 60), 'A replay.');
        self::assertTrue($this->assertions()->claim($client, 'jti-2', 60));
        self::assertTrue($this->assertions()->claim($other, 'jti-1', 60), "Another client's jti is its own.");
    }
}
