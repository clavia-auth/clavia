<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\JwksUri;

/**
 * The public keys a client publishes at its `jwks_uri` (RFC 7591 §2; docs/design/signed-authorization-requests.md
 * §5.5), as this server last read them.
 *
 * What is published there is held to the same rules as keys registered here ({@see ClientJwks}): a
 * document that breaks them is no key set. Every fetch is held to the outbound URL policy (https, a global
 * address, connecting to the addresses checked), answers in at most 64 KiB, and is bounded in rate, so a
 * stream of objects naming made-up keys cannot make this server fetch on every request.
 */
interface ClientKeySets
{
    public const int CACHE_SECONDS = 3600;
    public const int MIN_SECONDS_BETWEEN_FETCHES = 60;

    /**
     * The keys at `$uri`: the set read within {@see CACHE_SECONDS}, else read now (within the rate bound),
     * else the last set read, however old. Null when no set has ever been read and none can be now.
     */
    public function current(JwksUri $uri): ?ClientJwks;

    /**
     * The keys at `$uri`, read again now, for an object naming a key the current set lacks (a rotation at
     * the client). Null when it was already read in this window of {@see MIN_SECONDS_BETWEEN_FETCHES}, or
     * cannot be read.
     */
    public function refreshed(JwksUri $uri): ?ClientJwks;
}
