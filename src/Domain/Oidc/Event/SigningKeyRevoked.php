<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc\Event;

use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\DomainEvent;

/**
 * A signing key was withdrawn at once: out of the JWKS, and what this server recorded under it refused.
 */
final readonly class SigningKeyRevoked implements DomainEvent
{
    /**
     * @param bool $withinRotation Whether a rotation revoked it (*rotate and revoke*), rather than an operator
     *                             revoking a retired key on its own.
     * @param int  $tokensRevoked  How many JWT access tokens it had signed were revoked with it.
     */
    public function __construct(
        public SigningKey $key,
        public bool $withinRotation,
        public int $tokensRevoked,
    ) {
    }
}
