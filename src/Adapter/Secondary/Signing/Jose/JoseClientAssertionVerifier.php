<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Clavia\Application\Port\ClientAssertionVerifier;
use Clavia\Domain\Client\ClientAssertionRefusal;
use Clavia\Domain\Client\ClientJwks;

/**
 * {@see ClientAssertionVerifier} on `web-token/jwt-library`, verification only, read as a request object is
 * ({@see SignedClientJwt}): the header, the key picked by `kid` and algorithm, the signature, then the payload.
 */
final readonly class JoseClientAssertionVerifier implements ClientAssertionVerifier
{
    /** `draft-ietf-oauth-rfc7523bis`: the explicit type, which RFC 7515 §4.1.9 lets omit its `application/` prefix. */
    private const array TYPES = ['client-authentication+jwt', 'application/client-authentication+jwt'];

    #[\Override]
    public function verify(string $jws, ClientJwks $keys, array $allowed): array|ClientAssertionRefusal
    {
        $read = SignedClientJwt::read($jws, $keys, $allowed, self::TYPES);

        return is_string($read) ? ClientAssertionRefusal::from($read) : $read;
    }
}
