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

/** An encryption key is already active, so making one would be a rotation. */
final class EncryptionKeyAlreadyActive extends RuntimeException
{
    public static function for(EncryptionKey $active): self
    {
        return new self(sprintf(
            'Encryption key %s is already active. Run `clavia encryption-keys:rotate` to replace it: a rotation keeps '
            . 'it decrypting what clients encrypted to it until its grace ends.',
            $active->kid(),
        ));
    }
}
