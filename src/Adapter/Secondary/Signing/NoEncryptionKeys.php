<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing;

use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;

/**
 * {@see EncryptionKeys} for a remote key backend, until its encryption keys are named there (#396): none published,
 * nothing decrypted. A client finds no `use: enc` key in the JWKS, so it encrypts nothing.
 */
final readonly class NoEncryptionKeys implements EncryptionKeys
{
    #[\Override]
    public function publicKeys(): array
    {
        return [];
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey): string
    {
        throw new DecryptionFailed('This deployment holds no encryption key.');
    }
}
