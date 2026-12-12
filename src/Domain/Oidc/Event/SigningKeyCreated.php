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
 * A signing key was made outside a rotation: the first one, active, which signs tokens from now on,
 * or a next key, published to be promoted by a rotation.
 */
final readonly class SigningKeyCreated implements DomainEvent
{
    public function __construct(
        public SigningKey $key,
    ) {
    }
}
