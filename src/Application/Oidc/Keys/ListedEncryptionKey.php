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

/** An encryption key as an operator sees it: its place in the rotation, and whether it is published and decrypts now. */
final readonly class ListedEncryptionKey
{
    public function __construct(
        public EncryptionKey $key,
        public bool $published,
        public bool $decrypts,
    ) {
    }
}
