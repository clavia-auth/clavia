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
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;

/**
 * Checks a request object's signature (RFC 9101 §6.2; docs/design/signed-authorization-requests.md §4),
 * and only that: the JOSE work. What its claims must say is {@see RequestObjectClaims::check()}'s.
 */
interface RequestObjectVerifier
{
    /**
     * The claims of `$jws` when it is a compact JWS with one signature; its `typ` is `oauth-authz-req+jwt`
     * or absent; its `alg` is one of `$allowed`; the key {@see ClientJwks::keyFor()} picks by its `kid` and
     * that algorithm verifies the signature; and its payload is a JSON object naming no member twice.
     * Otherwise why not. A JWE is {@see RequestObjectRefusal::Malformed} here: {@see RequestObjectDecrypter} opens it
     * first, and what it holds must be a JWS.
     *
     * @param non-empty-list<RequestObjectAlgorithm> $allowed
     */
    #[\NoDiscard]
    public function verify(string $jws, ClientJwks $keys, array $allowed): RequestObjectClaims|RequestObjectRefusal;
}
