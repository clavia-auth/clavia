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
 * No key is active, so there is nothing to rotate away and revoke.
 */
final class NoSigningKeyToRevoke extends RuntimeException
{
    public static function create(): self
    {
        return new self(
            'No signing key is active, so there is nothing to revoke. Run `clavia keys:generate` to create one.',
        );
    }
}
