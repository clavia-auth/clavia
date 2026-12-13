<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Domain\Oidc\EncryptionKey;
use RuntimeException;

/** There is a next encryption key already: a rotation promotes it, and makes the one after. */
final class NextEncryptionKeyAlreadyPrepared extends RuntimeException
{
    public static function for(EncryptionKey $next): self
    {
        return new self(sprintf(
            'Encryption key %s is already the next key. Rotate to promote it: a rotation makes the one after.',
            $next->kid(),
        ));
    }
}
