<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use RuntimeException;

/**
 * No signing key has the `kid` named.
 */
final class SigningKeyNotFound extends RuntimeException
{
    public static function for(string $kid): self
    {
        return new self(sprintf('No signing key %s.', $kid));
    }
}
