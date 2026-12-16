<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Client\ClientId;

/**
 * The client assertions already spent (RFC 7523 §3 rule 7): a `jti` counts once per client, until its assertion
 * expires. A tenant's: two tenants' clients of the same id are two clients.
 */
interface ClientAssertionReplayCache
{
    /**
     * Record the assertion, atomically: true for the first time it is seen, false for a replay.
     *
     * @param positive-int $ttlSeconds How long it is kept: until the assertion expires, with the clock's leeway.
     */
    #[\NoDiscard]
    public function claim(ClientId $client, string $jti, int $ttlSeconds): bool;
}
