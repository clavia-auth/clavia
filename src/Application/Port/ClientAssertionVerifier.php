<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Client\ClientAssertionRefusal;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;

/**
 * The signature of a client assertion (`private_key_jwt`, OIDC Core §9, RFC 7523 §2.2), checked against the keys
 * the client registered; its claims are {@see \Clavia\Domain\Client\ClientAssertionClaims}'.
 */
interface ClientAssertionVerifier
{
    /**
     * The claims of `$jws` when it is a compact JWS with one signature; its `typ` is `client-authentication+jwt`
     * or absent (`draft-ietf-oauth-rfc7523bis`), so no other kind of JWT is taken for one; its `alg` is one of
     * `$allowed`; the key {@see ClientJwks::keyFor()} picks by its `kid` and that algorithm verifies the
     * signature; and its payload is a JSON object naming no member twice. Otherwise why not.
     *
     * @param non-empty-list<RequestObjectAlgorithm> $allowed The algorithms a client's key may sign with.
     *
     * @return array<string, mixed>|ClientAssertionRefusal
     */
    #[\NoDiscard]
    public function verify(string $jws, ClientJwks $keys, array $allowed): array|ClientAssertionRefusal;
}
