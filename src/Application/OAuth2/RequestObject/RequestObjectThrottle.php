<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\RequestObject;

use Clavia\Application\Port\AddressCounter;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;

/**
 * How many encrypted request objects an address sent that did not stand once opened
 * (docs/design/encrypted-request-objects.md §7): opening one costs a private-key operation anybody can ask for,
 * so past the limit an address's JWEs are refused unread.
 *
 * A counter of its own, never the sign-in throttle's: an object by value is a GET to the authorization endpoint,
 * which any page can make a visitor's browser send, so sharing the sign-in counter would let a hostile page lock its
 * visitors out of signing in. Here the most it can do is stop that address's encrypted requests for a window.
 * Counted by outcome, never per attempt, so a busy client pushing from one address is never refused.
 */
final readonly class RequestObjectThrottle
{
    /**
     * @param positive-int $maxFailures   As many as a sign-in allows (`CLAVIA_LOGIN_MAX_ATTEMPTS`).
     * @param positive-int $windowSeconds How long a failure counts (`CLAVIA_LOGIN_ATTEMPT_WINDOW`), restarted by each.
     */
    public function __construct(
        private AttemptCounter $counter,
        private int $maxFailures,
        private int $windowSeconds,
    ) {
    }

    public function isThrottled(string $clientAddress): bool
    {
        return $this->counter->count(self::subject($clientAddress)) >= $this->maxFailures;
    }

    public function recordFailure(string $clientAddress): void
    {
        $this->counter->increment(self::subject($clientAddress), $this->windowSeconds);
    }

    private static function subject(string $clientAddress): AttemptSubject
    {
        return AttemptSubject::perAddress(AddressCounter::RequestObject, $clientAddress);
    }
}
