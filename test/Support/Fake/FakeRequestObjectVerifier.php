<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Closure;

/**
 * A {@see RequestObjectVerifier} that answers what it is told, for the use cases' tests: the JOSE work
 * is the adapter's, held to its contract with real keys (`RequestObjectVerifierContract`). It records the
 * algorithms it was allowed, so a test can see the client's pinned one passed on.
 */
final class FakeRequestObjectVerifier implements RequestObjectVerifier
{
    /** @var list<RequestObjectAlgorithm> */
    public array $allowed = [];

    /** @var list<string> The objects it was handed, in order. */
    public array $objects = [];

    /** @var list<ClientJwks> The key sets it was asked to verify with, in order. */
    public array $keys = [];

    /** @var Closure(ClientJwks): (RequestObjectClaims|RequestObjectRefusal) */
    private Closure $answer;

    public function __construct(RequestObjectClaims|RequestObjectRefusal $answer)
    {
        $this->answer($answer);
    }

    public function answer(RequestObjectClaims|RequestObjectRefusal $answer): void
    {
        $this->answer = static fn (): RequestObjectClaims|RequestObjectRefusal => $answer;
    }

    /**
     * Answer by the keys it is handed: a set holding the key the object names, or not.
     *
     * @param callable(ClientJwks): (RequestObjectClaims|RequestObjectRefusal) $answer
     */
    public function answerBy(callable $answer): void
    {
        $this->answer = $answer(...);
    }

    #[\Override]
    public function verify(string $jws, ClientJwks $keys, array $allowed): RequestObjectClaims|RequestObjectRefusal
    {
        $this->allowed = $allowed;
        $this->objects[] = $jws;
        $this->keys[] = $keys;

        return ($this->answer)($keys);
    }
}
