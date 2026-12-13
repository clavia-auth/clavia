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

/**
 * What an encryption key rotation did: the key clients encrypt to now, the one it replaced (which still decrypts for
 * its grace), and the new next key.
 */
final readonly class EncryptionRotation
{
    public function __construct(
        public EncryptionKey $active,
        public ?EncryptionKey $retired,
        public EncryptionKey $next,
    ) {
    }
}
