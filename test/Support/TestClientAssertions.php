<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Secondary\Signing\Jose\JoseClientAssertionVerifier;
use Clavia\Application\OAuth2\ClientAuthentication\ReadClientAssertion;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryClientAssertionReplayCache;
use ClaviaTest\Support\Fake\InMemoryClientKeySets;

/** The door of client assertions (`private_key_jwt`) over the doubles, its signatures checked for real. */
final class TestClientAssertions
{
    private function __construct()
    {
    }

    public static function reader(?Clock $clock = null, ?CurrentHosts $hosts = null): ReadClientAssertion
    {
        $clock ??= new FrozenClock();

        return new ReadClientAssertion(
            new JoseClientAssertionVerifier(),
            new InMemoryClientKeySets($clock),
            new InMemoryClientAssertionReplayCache($clock),
            $hosts ?? FixedHosts::system(),
            $clock,
            300,
        );
    }
}
