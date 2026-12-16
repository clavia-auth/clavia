<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;

/**
 * {@see RequestObjectVerifier} on `web-token/jwt-library` (RFC 9101 §6.2, RFC 8725 §3.1): verification
 * only, the library's allowed use here.
 *
 * The order is fixed so that a forgery costs one signature check at most: the header is read (`typ`,
 * `alg` among those allowed, no `crit`), the key picked from the client's own by `kid` and algorithm
 * (never tried in turn), then the signature checked, and only then the payload read
 * ({@see SignedClientJwt}). Only the algorithms of
 * {@see \Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm} exist here: `none`, MACs and PS256
 * are not refused, they are absent. The algorithm is the header's only once it is one the key was
 * registered for.
 *
 * The payload must name no member twice (RFC 7519 §4): PHP's decoder keeps the last of two, so a second
 * `redirect_uri` could hide behind the first in whatever reads the object differently.
 */
final readonly class JoseRequestObjectVerifier implements RequestObjectVerifier
{
    /** RFC 9101 §10.8: the explicit type, which RFC 7515 §4.1.9 lets omit its `application/` prefix. */
    private const array TYPES = ['oauth-authz-req+jwt', 'application/oauth-authz-req+jwt'];

    #[\Override]
    public function verify(string $jws, ClientJwks $keys, array $allowed): RequestObjectClaims|RequestObjectRefusal
    {
        // A JWE is opened by the decrypter first (RFC 9101 §6.1): what reaches here is a JWS, or nothing.
        $read = SignedClientJwt::read($jws, $keys, $allowed, self::TYPES);

        return is_string($read) ? RequestObjectRefusal::from($read) : new RequestObjectClaims($read);
    }
}
