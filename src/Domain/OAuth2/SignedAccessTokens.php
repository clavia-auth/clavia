<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2;

/**
 * How many live access tokens a signing key's revocation would revoke
 * ({@see AccessTokenRepository::countSignedBy()}), in two parts that are not as sure as each other.
 */
final readonly class SignedAccessTokens
{
    /**
     * @param int<0, max> $exact     The tokens recorded with the key's `kid`: the key signed each of them.
     * @param int<0, max> $estimated The tokens recorded before the `kid` was kept, issued while the key was active for
     *                               an API that takes JWTs now: the key most likely signed them, but an API that took
     *                               opaque tokens then and JWTs now is counted all the same, as the revocation revokes
     *                               them all the same.
     */
    public function __construct(
        public int $exact,
        public int $estimated,
    ) {
    }

    /** For a key that never signed, or whose revocation would change nothing. */
    public static function none(): self
    {
        return new self(0, 0);
    }
}
